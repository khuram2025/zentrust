import hashlib
import hmac
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cloud import Cloud, now, digest


class Directory(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        root=Path(self.tmp.name)
        (root/"public").touch()
        self.cloud=Cloud(root)
        self.client=TestClient(TestServer(self.cloud.app()))
        await self.client.start_server()
        self.net=secrets.token_hex(8)
        self.setup_key("A")

    def setup_key(self,letter):
        self.key=Ed25519PrivateKey.generate()
        public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.id=digest(public)[:32]
        self.doc=dict(networks=[self.net],pin="sha256/"+letter*43+"=",public=public.hex(),
                      online=True,version="0.0.39-1")

    async def asyncTearDown(self):
        await self.client.close()
        self.tmp.cleanup()

    def sign(self,path,raw=b"",client=None):
        nonce=secrets.token_hex(16)
        stamp=str(now())
        who=client["id"] if client else self.id
        msg="\n".join(["ZT1",who,stamp,nonce,"POST" if raw else "GET",path,digest(raw)]).encode()
        sig=hmac.digest(bytes.fromhex(client["key"]),msg,"sha256") if client else self.key.sign(msg)
        return {"X-ZT-ID":who,"X-ZT-Time":stamp,"X-ZT-Nonce":nonce,"X-ZT-Proof":sig.hex()}

    async def pulse(self):
        raw=json.dumps(self.doc).encode()
        headers=self.sign("/pulse",raw)
        result=await self.client.post("/pulse",data=raw,headers=headers)
        self.assertEqual(result.status,200)
        replay=await self.client.post("/pulse",data=raw,headers=headers)
        self.assertEqual(replay.status,403)
        return await result.json()

    async def test_entitlement(self):
        a=await self.pulse()
        self.assertEqual(a["until"]-a["started"],15*86400)
        self.assertEqual(a["networks"],[self.net])
        self.doc["online"]=False
        self.assertEqual((await self.pulse())["networks"],[])
        self.doc["online"]=True
        self.assertEqual((await self.pulse())["until"],a["until"])
        with self.cloud.db:
            self.cloud.db.execute("update tenants set until=?",(now()-1,))
        self.assertEqual((await self.pulse())["status"],"Expired")
        self.assertFalse(self.cloud.active(self.id))
        with self.cloud.db:
            self.cloud.db.execute("update tenants set revoked=1")
        self.assertEqual((await self.pulse())["status"],"Revoked")

    async def test_isolation(self):
        self.assertEqual((await self.pulse())["networks"],[self.net])
        self.setup_key("B")
        self.assertEqual((await self.pulse())["networks"],[])
        response=await self.client.post("/pulse",json=self.doc)
        self.assertEqual(response.status,403)
        self.assertEqual((await self.client.get("/ready")).status,403)

    async def test_transport(self):
        await self.pulse()
        a=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
        res=await self.client.post("/join",json=dict(network=self.net,version="0.0.39"))
        self.assertEqual(res.status,200)
        device=await res.json()
        raw=json.dumps(dict(network=self.net)).encode()
        res=await self.client.post("/resolve",data=raw,headers=self.sign("/resolve",raw,device))
        self.assertEqual((await res.json())["pin_digest"],digest(device["pin"].encode()))
        b=await self.client.ws_connect("/session",headers=self.sign("/session",client=device))
        self.assertEqual(await a.receive_str(),"agent")
        await b.send_bytes(b"\x16\x03test")
        self.assertEqual(await a.receive_bytes(),b"\x16\x03test")
        await a.send_bytes(b"ok")
        self.assertEqual(await b.receive_bytes(),b"ok")
        await b.close()
        await a.close()
        self.doc["networks"]=[]
        await self.pulse()
        res=await self.client.post("/resolve",data=raw,headers=self.sign("/resolve",raw,device))
        self.assertEqual(res.status,403)
