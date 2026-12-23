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

    async def test_controller_upgrade_chain(self):
        root = self.cloud.root
        self.cloud.archive = root / "prerequisites"
        for folder in ("controller-32", "controller-37", "controller-38",
                       "controller-39", "controller-40", "controller-41", "stable"):
            parent = (root if folder == "stable" else self.cloud.archive) / folder
            parent.mkdir(parents=True)
            for name in ("controller.deb", "release.json", "release.sig"):
                (parent / name).write_text(folder)
        path = "/feed/controller/stable/"
        manifest = path + "release.json"
        self.assertEqual((await self.client.get(manifest)).status, 403)
        for version, expected in [
            ("0.0.39-1", 32), ("0.0.47-1", 32), ("0.0.52-1", 32),
            ("0.0.53-1", 37), ("0.0.55-2", 37), ("0.0.56-1", 37),
            ("0.0.57-1", 38), ("0.0.58-1", 39), ("0.0.59-1", 40),
            ("0.0.60-1", 41), ("0.0.61-1", None), ("0.0.62-1", None),
        ]:
            self.doc["version"] = version
            await self.pulse()
            for name in ("controller.deb", "release.json", "release.sig"):
                req = path + name
                resp = await self.client.get(req+"?version=0.0.61-1", headers=self.sign(req))
                self.assertEqual(resp.status, 200, version)
                self.assertEqual(await resp.text(), f"controller-{expected}" if expected else "stable")
        self.doc["version"] = "0.0.58-1"
        await self.pulse()
        (self.cloud.archive / "controller-39" / "release.json").unlink()
        self.assertEqual((await self.client.get(manifest, headers=self.sign(manifest))).status, 404)
        self.doc["version"] = "0.0.35-1"
        await self.pulse()
        self.assertEqual((await self.client.get(manifest, headers=self.sign(manifest))).status, 409)
        with self.cloud.db:
            self.cloud.db.execute("UPDATE tenants SET until=?", (now()-1,))
        self.assertEqual((await self.client.get(manifest, headers=self.sign(manifest))).status, 403)
