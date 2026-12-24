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
        from aiohttp import TCPConnector
        self.client=TestClient(TestServer(self.cloud.app()),connector=TCPConnector(limit=650))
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

    async def test_independent_replica(self):
        import asyncio
        from cloud import sync_challenge,region_key
        from connector import headers
        from cryptography.hazmat.primitives.serialization import PrivateFormat,NoEncryption
        url="https://gw-us01.zentryc.com/zt-cloud/v1"
        secret=secrets.token_bytes(32)
        policy=dict(url=url,key=secret.hex())
        (self.cloud.root/("region-"+self.id)).write_text(json.dumps(policy))
        cfg=dict(id=self.id,url=url,regional=True,key=self.key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex())
        self.assertEqual((await self.pulse())["regions"],[url])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"replica.json").write_text(json.dumps(dict(policy,tenant=self.id,pin=self.doc["pin"],origin="https://zentryc.com/zt-cloud/v1")))
            secondary=Cloud(root)
            # Drive synchronization explicitly without any external requests.
            app=secondary.app()
            app.cleanup_ctx.remove(secondary.replicate)
            async with TestClient(TestServer(app)) as region:
                raw=json.dumps(self.doc).encode()
                async def pulse():
                    return await region.post("/pulse",data=raw,headers=headers(cfg,"/pulse",raw,"POST"))
                self.assertEqual((await pulse()).status,403)
                async def sync():
                    stamp=str(now())
                    nonce=secrets.token_hex(16)
                    msg=sync_challenge(self.id,url,stamp,nonce)
                    h={"X-ZT-ID":self.id,"X-ZT-Nonce":nonce,"X-ZT-Time":stamp,
                       "X-ZT-Proof":hmac.digest(secret,msg,"sha256").hex()}
                    resp=await self.client.post("/snapshot",headers=h)
                    self.assertEqual(resp.status,200)
                    data=await resp.read()
                    self.assertEqual((await self.client.post("/snapshot",headers=h)).status,403)
                    from aiohttp.web import HTTPForbidden
                    with self.assertRaises(HTTPForbidden):
                        secondary.apply_snapshot(data+b" ",msg,resp.headers["X-ZT-Reply"])
                    secondary.apply_snapshot(data,msg,resp.headers["X-ZT-Reply"])
                    await secondary.expire()
                a=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
                station=await (await self.client.post("/join",json=dict(network=self.net,version="0.0.64"))).json()
                self.assertEqual(station["regions"],url)
                await sync()
                self.assertEqual((await region.post("/pulse",data=raw,headers=self.sign("/pulse",raw))).status,403)
                self.assertEqual((await pulse()).status,200)
                self.assertEqual((await region.post("/join",json=dict(network=self.net,version="0.0.64"))).status,403)
                station2=dict(station,key=region_key(bytes.fromhex(station["key"]),url).hex())
                buf=json.dumps(dict(network=self.net)).encode()
                async def resolve(st):
                    return await region.post("/resolve",data=buf,headers=self.sign("/resolve",buf,st))
                self.assertEqual((await resolve(station)).status,403)
                self.assertEqual((await resolve(station2)).status,200)
                self.assertEqual((await self.client.post("/resolve",data=buf,headers=self.sign("/resolve",buf,station2))).status,403)
                b=await region.ws_connect("/ready",headers=headers(cfg,"/ready"))
                await a.close()
                c=await region.ws_connect("/session",headers=self.sign("/session",client=station2))
                self.assertEqual(await asyncio.wait_for(b.receive_str(),4),"agent")
                await c.send_bytes(b"\x16\x03test")
                self.assertEqual(await b.receive_bytes(),b"\x16\x03test")
                self.cloud.db.execute("DELETE FROM clients")
                await sync()
                self.assertEqual((await resolve(station2)).status,403)
                await c.close()
                await b.close()
                self.cloud.db.execute("UPDATE tenants SET revoked=1")
                await sync()
                self.assertFalse(secondary.active(self.id))
                self.assertEqual((await (await pulse()).json())["status"],"Revoked")
                secondary.db.execute("UPDATE tenants SET until=0,revoked=0")
                self.assertEqual((await pulse()).status,403)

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

    async def test_h2_multiplex_and_fallback(self):
        import asyncio
        from h2link import Link, WIDTH
        from aiohttp import WSServerHandshakeError
        await self.pulse()
        with self.assertRaises(WSServerHandshakeError):
            await self.client.ws_connect("/multiplex",headers=self.sign("/multiplex"))
        self.cloud.mux_enabled=True
        carrier=await self.client.ws_connect("/multiplex",headers=self.sign("/multiplex"))

        async def echo(stream):
            async for data in stream:
                await stream.send_bytes(data)

        link=Link(carrier.send_bytes,False,echo)
        await link.start()
        async def pump():
            try:
                async for msg in carrier:
                    await link.receive(msg.data)
            finally:
                await link.stop()
        pump_task=asyncio.create_task(pump())
        agents=[]
        try:
            for _ in range(WIDTH//3):
                r=await self.client.post("/join",json=dict(network=self.net,version="0.0.63"))
                device=await r.json()
                for _ in range(3):
                    agents.append(await self.client.ws_connect("/session",headers=self.sign("/session",client=device)))
            async def exchange(pair):
                i,ws=pair
                message=b"\x16\x03"+i.to_bytes(2,"big")+secrets.token_bytes(82000)
                await ws.send_bytes(message)
                payload=bytearray()
                while len(payload)<len(message):
                    payload.extend(await asyncio.wait_for(ws.receive_bytes(),10))
                self.assertEqual(payload,message)
            await asyncio.gather(*(exchange(a) for a in enumerate(agents)))
            stats=self.cloud.availability(self.id)
            self.assertEqual((stats["multiplex_links"],stats["busy"]),(1,WIDTH))
            await agents[0].close()
            await exchange((1,agents[1]))
            legacy=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
            await carrier.close()
            await pump_task
            await asyncio.gather(*(ws.close() for ws in agents))
            b=await self.client.ws_connect("/session",headers=self.sign("/session",client=device))
            self.assertEqual(await asyncio.wait_for(legacy.receive_str(),4),"agent")
            await b.send_bytes(b"\x16\x03fallback")
            self.assertEqual(await legacy.receive_bytes(),b"\x16\x03fallback")
            await b.close()
            await legacy.close()
        finally:
            await carrier.close()
            await asyncio.gather(pump_task,*(ws.close() for ws in agents),return_exceptions=True)

    async def test_two_isolated_gateways_share_identity_not_streams(self):
        import asyncio
        from aiohttp import WSServerHandshakeError
        await self.pulse()
        other=Cloud(self.cloud.root)
        async with TestClient(TestServer(other.app())) as region:
            a=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
            b=await region.ws_connect("/ready",headers=self.sign("/ready"))
            device=await (await self.client.post("/join",json=dict(network=self.net,version="0.0.63"))).json()
            self.assertEqual(device["controller"],self.id)
            raw=json.dumps(dict(network=self.net)).encode()
            try:
                for gate in [self.client,region]:
                    res=await gate.post("/resolve",data=raw,headers=self.sign("/resolve",raw,device))
                    doc=await res.json()
                    self.assertEqual(doc["controller"],self.id)
                    self.assertEqual(doc["pin_digest"],digest(device["pin"].encode()))
                await a.close()
                # Issue the session on the other gateway without a new join.
                c=await region.ws_connect("/session",headers=self.sign("/session",client=device))
                self.assertEqual(await asyncio.wait_for(b.receive_str(),4),"agent")
                await c.send_bytes(b"\x16\x03change-region")
                self.assertEqual(await b.receive_bytes(),b"\x16\x03change-region")
                self.doc["networks"]=[]
                await self.pulse()
                await other.expire()
                with self.assertRaises(WSServerHandshakeError):
                    await region.ws_connect("/session",headers=self.sign("/session",client=device))
                self.assertEqual(len(self.cloud.sessions),0)
                await c.close()
            finally:
                await a.close()
                await b.close()
        other.db.close()

    async def test_direct_candidate_is_scoped_authenticated_and_optional(self):
        await self.pulse()
        ready=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
        self.addAsyncCleanup(ready.close)
        device=await (await self.client.post("/join",json=dict(network=self.net,version="0.0.63"))).json()
        path=self.cloud.root/("direct-"+self.id)
        (self.cloud.root/("direct-"+"a"*32)).write_text("8.8.8.8")
        for ip,expected in [(None,""),("127.0.0.1",""),("169.254.169.254",""),
                ("10.0.0.1",""),("8.8.8.8:9443",""),("224.0.0.1",""),
                ("8.8.8.8","https://8.8.8.8:8443"),("","")]:
            if ip is not None:
                path.write_text(ip)
            raw=json.dumps(dict(network=self.net)).encode()
            headers=self.sign("/resolve",raw,device)
            response=await self.client.post("/resolve",data=raw,headers=headers)
            body=await response.read()
            tag=hmac.digest(bytes.fromhex(device["key"]),b"ZT1-response\n"+
                         headers["X-ZT-Nonce"].encode()+b"\n"+body,"sha256").hex()
            self.assertEqual(tag,response.headers["X-ZT-Reply"])
            doc=json.loads(body)
            self.assertEqual(doc["candidate"],expected)
            self.assertEqual(doc["controller"],self.id)
            self.assertEqual(doc["endpoint"],"/session")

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

    async def test_pilot_is_pinned_to_an_authenticated_controller_and_base(self):
        self.doc["version"]="0.0.58-1"
        await self.pulse()
        self.cloud.archive=self.cloud.root/"archive"
        old=self.cloud.archive/"controller-39"
        trial=self.cloud.archive/"controller-99"
        for folder in [old,trial]:
            folder.mkdir(parents=True)
            for name in ("release.json","release.sig","controller.deb"):
                (folder/name).write_text("old" if folder==old else "new")
        meta=json.dumps(dict(sequence=99,channel="stable")).encode()
        (trial/"release.json").write_bytes(meta)
        path="/feed/controller/stable/controller.deb"
        policy=self.cloud.root/("pilot-"+self.id+".json")
        item={"from":self.doc["version"],"tenant":self.id,"paused":False,"until":now()+100,
              "sequence":99,"manifest_sha256":digest(meta)}
        async def get():
            return await self.client.get(path+"?sequence=99",headers=self.sign(path))
        for override in [dict(paused=True),dict(until=now()-5),{"from":"0.0.62-1"}]:
            policy.write_text(json.dumps({**item,**override}))
            self.assertEqual(await (await get()).text(),"old")
        policy.write_text(json.dumps(item))
        response=await get()
        self.assertEqual(await response.text(),"new")
        self.assertEqual(response.headers["Cache-Control"],"private, no-store")
        self.net=secrets.token_hex(8)
        self.setup_key("B")
        self.doc["version"]="0.0.58-1"
        await self.pulse()
        self.assertEqual(await (await get()).text(),"old")
        other=self.cloud.root/("pilot-"+self.id+".json")
        other.write_text(json.dumps({**item,"tenant":self.id}))
        (trial/"release.json").write_text("{}")
        self.assertEqual((await get()).status,503)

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

    def test_reconnects_reuse_verified_tls_context(self):
        import connector
        import ssl
        first=connector.gateway_tls()
        self.assertEqual(first.verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(first.check_hostname)
        for _ in range(5000):
            self.assertIs(connector.gateway_tls(),first)

    def test_trusted_regions(self):
        from connector import valid_regions
        primary="https://zentryc.com/zt-cloud/v1"
        secondary="https://west.zentryc.com/zt-cloud/v1"
        self.assertTrue(valid_regions([secondary],primary))
        for invalid in [None,[{}],[secondary,secondary],[primary],[secondary+"?redirect=1"],
                        [secondary.replace(".com/",".com.example.org/")]]:
            self.assertFalse(valid_regions(invalid,primary))

    async def test_tunnel_burst_and_recovery(self):
        import asyncio
        import connector
        from unittest.mock import patch
        await self.pulse()
        agents = set()

        async def simulated_slot(config, ready, assigned):
            async with self.client.ws_connect("/ready",headers=self.sign("/ready")) as sock:
                agents.add(sock)
                try:
                    self.assertEqual(await sock.receive_str(),"agent")
                    assigned.set()
                    async for msg in sock:
                        await sock.send_bytes(msg.data)
                finally:
                    agents.discard(sock)

        async def settle(active):
            for _ in range(130):
                stats = self.cloud.availability(self.id)
                if stats["available"] == connector.CLOUD_RESERVE and stats["busy"] == active:
                    return
                await asyncio.sleep(.05)
            self.fail(str(stats))

        async def open_session(device):
            sock=await self.client.ws_connect("/session",headers=self.sign("/session",client=device))
            msg=b"\x16\x03"+secrets.token_bytes(12)
            await sock.send_bytes(msg)
            self.assertEqual(await asyncio.wait_for(sock.receive_bytes(),5),msg)
            return sock

        with patch.object(connector,"slot",simulated_slot):
            task=asyncio.create_task(connector.serve(dict(mode="nat",cloud=True,url="https://unit.invalid")))
            sessions=[]
            try:
                await settle(0)
                for _ in range(14):
                    response=await self.client.post("/join",json=dict(network=self.net,version="0.0.61"))
                    device=await response.json()
                    sessions.extend(await asyncio.gather(*(open_session(device) for _ in range(3))))
                await settle(42)
                row=await self.pulse()
                self.assertEqual((row["clients"],row["busy"],row["capacity_rejections"]),(14,42,0))
                self.assertEqual(row["available"],connector.CLOUD_RESERVE)
                # 100 identities, two or three sessions per client.
                for _ in range(86):
                    dev=await (await self.client.post("/join",json={"network":self.net,"version":"0.0.62"})).json()
                    sessions.extend(await asyncio.gather(open_session(dev),open_session(dev)))
                await settle(214)
                row=await self.pulse()
                self.assertEqual((row["clients"],row["busy"],row["available"],row["capacity_rejections"]),
                                 (100,214,16,0))
                await asyncio.gather(*(ws.close() for ws in sessions))
                await settle(0)
                sessions=[await open_session(device)]
                await settle(1)
                self.doc["networks"]=[]
                await asyncio.wait_for(asyncio.gather(self.pulse(),sessions[0].receive()),5)
                self.assertTrue(sessions[0].closed)
            finally:
                for ws in sessions:
                    await ws.close()
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    async def test_queued_session_stays_with_its_tenant(self):
        import asyncio
        await self.pulse()
        agent=await self.client.ws_connect("/ready",headers=self.sign("/ready"))
        client=await (await self.client.post("/join",json={"network":self.net,"version":"0.0.61"})).json()
        await agent.close()
        await asyncio.sleep(.05)
        waiting=asyncio.ensure_future(self.client.ws_connect("/session",headers=self.sign("/session",client=client)))
        try:
            for _ in range(40):
                if self.cloud.waiting.get(self.id):
                    break
                await asyncio.sleep(.025)
            self.assertEqual(self.cloud.waiting.get(self.id),1)
            self.doc["networks"]=[]
            await self.pulse()
            from aiohttp import WSServerHandshakeError
            with self.assertRaises(WSServerHandshakeError) as ctx:
                await waiting
            self.assertEqual(ctx.exception.status,403)
            self.assertFalse(self.cloud.waiting)
        finally:
            waiting.cancel()
            await asyncio.gather(waiting,return_exceptions=True)
