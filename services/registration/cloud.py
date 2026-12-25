"""Network directory and device-only rendezvous for standalone appliances."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from aiohttp import web, WSMsgType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(os.getenv("ZT_CLOUD_STATE", "/var/lib/zt-cloud"))
def valid_region(url):
    return isinstance(url,str) and re.fullmatch(r"https://gw-[a-z0-9-]{1,27}\.zentryc\.com/zt-cloud/v1",url)

def region_key(secret,url):
    return hmac.digest(secret,("ZT-REGION-1\n"+url).encode(),"sha256")

def sync_challenge(tenant,url,stamp,nonce):
    return "\n".join(("ZT-SYNC-1",tenant,url,stamp,nonce)).encode()

def now():
    return int(time.time())

def digest(data):
    return hashlib.sha256(data).hexdigest()

def require(ok):
    if not ok:
        raise web.HTTPForbidden()

def valid(s, size=16):
    return isinstance(s,str) and len(s)==size and re.fullmatch("[a-f0-9]+",s)

# The first supported standalone image in this chain was 0.0.39.
# Keys are installed patch releases. Values name immutable signed prerequisite
# directories, independent of the moving stable channel.
PREREQUISITES = {
    **dict.fromkeys(range(39, 53), 32),   # old updater -> 0.0.53
    **dict.fromkeys(range(53, 57), 37),   # schema 17/20 -> 0.0.57
    57: 38,  # schema 20 -> 23
    58: 39,  # schema 23 -> 25
    59: 40,  # schema 25 -> 26
    60: 41,  # verified 0.0.61 baseline for device MFA
}


def controller_folder(version, root, archive):
    """Use only a signed-in controller's pulse, never a URL parameter."""
    match = re.fullmatch(r"0\.0\.(0|[1-9][0-9]*)-[1-9][0-9]*", version or "")
    if not match or int(match[1]) < 39:
        raise web.HTTPConflict(text="Check the installed controller version and refresh registration.")
    sequence = PREREQUISITES.get(int(match[1]))
    if sequence is None:
        return root / "stable"
    return archive / f"controller-{sequence}"


MAX_TUNNELS = 256
MAX_TOTAL_TUNNELS = 2500
MAX_PENDING = 64
MAX_OPEN_SOCKETS = 3500


class Cloud:
    def __init__(self, root=ROOT, archive=Path(__file__).resolve().parent):
        self.archive=archive
        self.root=root
        self.db=sqlite3.connect(root/"cloud.sqlite")
        self.db.row_factory=sqlite3.Row
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS tenants(
          id TEXT PRIMARY KEY, public TEXT UNIQUE, pin TEXT UNIQUE, started INT, until INT,
          seen INT DEFAULT 0, version TEXT, revoked INT DEFAULT 0, plan TEXT DEFAULT 'Trial',
          traffic INT DEFAULT 0);
        CREATE TABLE IF NOT EXISTS reports(tenant TEXT PRIMARY KEY,event TEXT,version TEXT,stamp INT);
        CREATE TABLE IF NOT EXISTS networks(id TEXT PRIMARY KEY, tenant TEXT, live INT);
        CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, network TEXT, secret BLOB, version TEXT, seen INT);
        CREATE TABLE IF NOT EXISTS proofs(who TEXT, nonce TEXT, expires INT, PRIMARY KEY(who,nonce));
        CREATE INDEX IF NOT EXISTS expiry ON proofs(expires);
        CREATE INDEX IF NOT EXISTS owner ON networks(tenant);
        CREATE INDEX IF NOT EXISTS members ON clients(network);
        """)
        self.replica=None
        if (root/"replica.json").is_file():
            cfg=json.loads((root/"replica.json").read_bytes())
            require(valid(cfg["tenant"],32) and valid(cfg["key"],64) and valid_region(cfg["url"]))
            require(cfg["origin"]=="https://zentryc.com/zt-cloud/v1")
            self.replica=cfg
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS last_pulse(id TEXT PRIMARY KEY);
              CREATE TABLE IF NOT EXISTS sync_state(id INT PRIMARY KEY,paid_until INT,issued INT);
            """)
            # Reboot requires fresh authority and a fresh independent heartbeat.
            with self.db:
                self.db.execute("UPDATE tenants SET seen=0,until=0")
        self.pool={}
        self.sessions={}
        self.traffic={}
        self.opening={}
        self.waiting={}
        self.rejected={}
        self.mux_enabled=os.getenv("ZT_H2_LINK")=="1"
        self.carriers={}

    # Both roles are opt-in. A replica cannot mint a trial, add a network,
    # renew its own authorization, or obtain primary station credentials.
    def region_policy(self,tenant):
        if self.replica or not valid(tenant,32):
            return None
        try:
            item=json.loads((self.root/("region-"+tenant)).read_bytes())
            if valid_region(item["url"]) and valid(item["key"],64):
                return item
        except (OSError,ValueError,TypeError,KeyError):
            pass
        return None

    def regions(self,tenant):
        policy=self.region_policy(tenant)
        return [policy["url"]] if policy else []

    async def snapshot(self,r):
        tenant=r.headers.get("X-ZT-ID","")
        item=self.region_policy(tenant)
        require(item)
        key=bytes.fromhex(item["key"])
        challenge=r.headers.get("X-ZT-Nonce","")
        stamp=r.headers.get("X-ZT-Time","")
        require(valid(challenge,32) and re.fullmatch("[0-9]{10}",stamp) and abs(now()-int(stamp))<=60)
        challenge_bytes=sync_challenge(tenant,item["url"],stamp,challenge)
        proof=r.headers.get("X-ZT-Proof","")
        require(valid(proof,64) and hmac.compare_digest(proof,hmac.digest(key,challenge_bytes,"sha256").hex()))
        with self.db:
            require(self.db.execute("INSERT OR IGNORE INTO proofs VALUES(?,?,?)",(tenant,challenge,now()+190)).rowcount==1)
            row=self.one("SELECT id,public,pin,started,until,plan,revoked FROM tenants WHERE id=?",tenant)
            require(row)
            networks=[x[0] for x in self.db.execute("SELECT id FROM networks WHERE tenant=? AND live=1",(tenant,))]
            clients=[]
            for c in self.db.execute("SELECT c.* FROM clients c JOIN networks n ON c.network=n.id WHERE n.tenant=? AND n.live=1 LIMIT 4097",(tenant,)):
                require(len(clients)<4096)
                clients.append([c["id"],c["network"],region_key(c["secret"],item["url"]).hex(),c["version"],c["seen"]])
        raw=json.dumps(dict(tenant=dict(row),issued=now(),networks=networks,clients=clients),separators=(",",":")).encode()
        signature=hmac.digest(key,b"ZT-SNAPSHOT-1\n"+challenge_bytes+raw,"sha256")
        return web.Response(body=raw,content_type="application/json",headers={"Cache-Control":"no-store, no-transform","X-ZT-Reply":signature.hex()})

    def apply_snapshot(self,raw,challenge,signature):
        cfg=self.replica
        mac=hmac.digest(bytes.fromhex(cfg["key"]),b"ZT-SNAPSHOT-1\n"+challenge+raw,"sha256")
        require(valid(signature,64) and hmac.compare_digest(mac.hex(),signature))
        data=json.loads(raw)
        t=data["tenant"]
        tenant=cfg["tenant"]
        require(t["id"]==tenant and t["pin"]==cfg["pin"] and digest(bytes.fromhex(t["public"]))[:32]==tenant)
        require(abs(now()-data["issued"])<=65)
        previous=self.one("SELECT issued FROM sync_state WHERE id=1")
        require(not previous or data["issued"]>=previous[0])
        require(len(data["networks"])<=256 and len(data["clients"])<=4096)
        with self.db:
            # Never reuse a database prepared for another site.
            require(not self.one("SELECT 1 FROM tenants WHERE id<>?",tenant))
            until=min(t["until"],data["issued"]+300)
            self.db.execute("""INSERT INTO tenants(id,public,pin,started,until,plan,revoked)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                until=excluded.until,plan=excluded.plan,revoked=excluded.revoked""",
                (tenant,t["public"],t["pin"],t["started"],until,t["plan"],t["revoked"]))
            self.db.execute("DELETE FROM clients")
            self.db.execute("DELETE FROM networks")
            for net in data["networks"]:
                require(valid(net))
                self.db.execute("INSERT INTO networks VALUES(?,?,0)",(net,tenant))
            for who,net,secret,version,seen in data["clients"]:
                require(valid(who,32) and net in data["networks"] and valid(secret,64))
                self.db.execute("INSERT INTO clients VALUES(?,?,?,?,?)",(who,net,bytes.fromhex(secret),version,seen))
            self.db.execute("UPDATE networks SET live=1 WHERE id IN (SELECT id FROM last_pulse)")
            self.db.execute("INSERT OR REPLACE INTO sync_state VALUES(1,?,?)",(t["until"],data["issued"]))

    async def sync_once(self,session):
        c=self.replica
        stamp=str(now())
        nonce=secrets.token_hex(16)
        msg=sync_challenge(c["tenant"],c["url"],stamp,nonce)
        proof=hmac.digest(bytes.fromhex(c["key"]),msg,"sha256").hex()
        headers={"X-ZT-ID":c["tenant"],"X-ZT-Time":stamp,"X-ZT-Nonce":nonce,"X-ZT-Proof":proof,"Accept-Encoding":"identity"}
        async with session.post(c["origin"]+"/snapshot",headers=headers,allow_redirects=False) as resp:
            require(resp.status==200 and resp.headers.get("Content-Encoding","identity")=="identity")
            require(resp.content_length is None or 0<resp.content_length<1048576)
            raw=bytearray()
            async for chunk in resp.content.iter_chunked(16384):
                require(len(raw)+len(chunk)<1048576)
                raw.extend(chunk)
            self.apply_snapshot(bytes(raw),msg,resp.headers.get("X-ZT-Reply",""))
        await self.expire()

    async def replicate(self,app):
        if not self.replica:
            yield
            return
        from aiohttp import ClientSession,ClientTimeout
        async with ClientSession(timeout=ClientTimeout(total=8),trust_env=False,auto_decompress=False) as session:
            async def refresh():
                while True:
                    try:
                        await self.sync_once(session)
                    except Exception:
                        # An unreachable primary must not extend a cached lease.
                        pass
                    await asyncio.sleep(15)
            task=asyncio.create_task(refresh())
            try:
                yield
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    def socket_count(self):
        return sum(map(len,self.pool.values()))+sum(self.opening.values())+len(self.sessions)

    def availability(self, tenant):
        pool = self.pool.get(tenant, {})
        return dict(multiplex_links=sum(t==tenant for t in self.carriers.values()),available=sum(v is None and not w.closed for w,v in pool.items()),
                    busy=sum(v is not None for v in pool.values()),
                    limit=MAX_TUNNELS, capacity_rejections=self.rejected.get(tenant,0))

    def one(self,stmt,*args):
        return self.db.execute(stmt,args).fetchone()

    async def auth(self, r, station=False):
        raw=await r.read()
        h=r.headers
        who,stamp,nonce,sig=[h.get("X-ZT-"+name,"") for name in ("ID","Time","Nonce","Proof")]
        require(valid(who,32) and valid(nonce,32) and stamp.isdigit() and len(stamp)==10 and abs(now()-int(stamp))<=90)
        msg="\n".join(("ZT1",who,stamp,nonce,r.method,r.path,digest(raw))).encode()
        if self.replica and not station:
            require(who==self.replica["tenant"] and r.path in ("/pulse","/ready","/multiplex"))
            msg=b"ZT-REGION-1\n"+self.replica["url"].encode()+b"\n"+msg
        try:
            body=json.loads(raw or b"{}")
            require(isinstance(body,dict))
            if station:
                row=self.one("SELECT c.*,n.tenant FROM clients c JOIN networks n ON c.network=n.id WHERE c.id=? AND n.live=1",who)
                require(row and valid(sig,64) and hmac.compare_digest(hmac.digest(row["secret"],msg,"sha256").hex(),sig))
                tenant=row["tenant"]
            else:
                tenant=who
                row=self.one("SELECT * FROM tenants WHERE id=?",tenant)
                public=row["public"] if row else body.get("public")
                require(valid(public,64) and digest(bytes.fromhex(public))[:32]==who and valid(sig,128))
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(sig),msg)
            with self.db:
                self.db.execute("INSERT INTO proofs VALUES(?,?,?)",(who,nonce,now()+190))
        except Exception:
            raise web.HTTPForbidden() from None
        if r.path!="/pulse":
            require(self.active(tenant))
        return tenant,row,body

    def active(self,tenant):
        return self.one("SELECT * FROM tenants WHERE id=? AND NOT revoked AND until>? AND seen>?",tenant,now(),now()-130)

    async def pulse(self,r):
        tenant,t,b=await self.auth(r)
        if self.replica:
            require(t and t["until"]>now())
        nets=b.get("networks")
        pin=b.get("pin")
        version=b.get("version")
        require(isinstance(nets,list) and len(nets)<=256 and all(valid(x) for x in nets))
        require(isinstance(version,str) and re.fullmatch(r"[0-9.~-]{1,40}",version))
        require(isinstance(pin,str) and re.fullmatch(r"sha256/[A-Za-z0-9+/]{43}=",pin))
        with self.db:
            if not t:
                require((self.root/"public").exists() or (self.root/("allow-"+digest(pin.encode()))).exists())
                require(not self.one("SELECT 1 FROM tenants WHERE pin=?",pin))
                require(self.one("SELECT count(*) FROM tenants")[0]<10000)
                self.db.execute("INSERT INTO tenants(id,public,pin,started,until) VALUES(?,?,?,?,?)",(tenant,b["public"],pin,now(),now()+15*86400))
                t=self.one("SELECT * FROM tenants WHERE id=?",tenant)
            require(t["pin"]==pin)
            status="Revoked" if t["revoked"] else "Expired" if t["until"]<=now() else "Active"
            enabled=status=="Active" and b.get("online") is True
            self.db.execute("UPDATE tenants SET seen=?,version=? WHERE id=?",(now() if enabled else 0,version,tenant))
            self.db.execute("UPDATE networks SET live=0 WHERE tenant=?",(tenant,))
            if self.replica:
                self.db.execute("DELETE FROM last_pulse")
                if enabled:
                    self.db.executemany("INSERT OR IGNORE INTO last_pulse VALUES(?)",[(n,) for n in nets])
                    self.db.execute("UPDATE networks SET live=1 WHERE id IN (SELECT id FROM last_pulse)")
            elif enabled:
                capacity=4096-self.one("SELECT count(*) FROM networks WHERE tenant=?",tenant)[0]
                for n in set(nets):
                    if not self.one("SELECT 1 FROM networks WHERE id=?",n):
                        if capacity<=0:
                            continue
                        capacity-=1
                    self.db.execute("INSERT INTO networks VALUES(?,?,1) ON CONFLICT(id) DO UPDATE SET live=1 WHERE tenant=excluded.tenant",(n,tenant))
            published=[x[0] for x in self.db.execute("SELECT id FROM networks WHERE tenant=? AND live=1",(tenant,))]
        await self.expire()
        paid_until=self.one("SELECT paid_until FROM sync_state WHERE id=1")[0] if self.replica else t["until"]
        return web.json_response(dict(id=tenant,plan=t["plan"],status=status,started=t["started"],until=paid_until,
            regions=self.regions(tenant),networks=published,ready=len(self.pool.get(tenant,{})),clients=len({s[2] for s in self.sessions.values() if s[0]==tenant}),
            traffic=t["traffic"],expires=min(now()+130,t["until"]) if enabled else 0,**self.availability(tenant)))

    async def join(self,r):
        require(not self.replica)
        try:
            b=await r.json()
            net=b["network"]
            version=b["version"]
            require(valid(net) and isinstance(version,str) and re.fullmatch(r"[0-9.]{1,24}",version))
        except Exception:
            raise web.HTTPBadRequest() from None
        n=self.one("SELECT * FROM networks WHERE id=? AND live=1",net)
        t=n and self.active(n["tenant"])
        require(t and self.pool.get(t["id"]))
        require(self.one("SELECT count(*) FROM clients WHERE network=?",net)[0]<512)
        who,key=secrets.token_hex(16),secrets.token_bytes(32)
        with self.db:
            self.db.execute("INSERT INTO clients VALUES(?,?,?,?,?)",(who,net,key,version,now()))
        return web.json_response(dict(id=who,key=key.hex(),network=net,pin=t["pin"],controller=t["id"],regions=",".join(self.regions(t["id"]))))

    def approved_endpoint(self,tenant):
        # Provisioned only at the directory, never taken from join requests,
        # headers, the untrusted network ID, or the source address of a proxy.
        try:
            value=(self.root/("direct-"+tenant)).read_text(encoding="ascii").strip()
            addr=ipaddress.IPv4Address(value)
            if addr.is_global and not addr.is_multicast and not addr.is_reserved:
                return f"https://{addr}:8443"
        except (OSError,ValueError):
            pass
        return ""

    async def resolve(self,r):
        tenant,c,b=await self.auth(r,True)
        require(b.get("network")==c["network"])
        with self.db:
            self.db.execute("UPDATE clients SET seen=? WHERE id=?",(now(),c["id"]))
        raw=json.dumps(dict(network=c["network"],controller=tenant,mode="nat",endpoint="/session",epoch=1,expires=now()+100,
            pin_digest=digest(self.active(tenant)["pin"].encode()),
            regions=self.regions(tenant),candidate=self.approved_endpoint(tenant))).encode()
        mac=hmac.digest(c["secret"],b"ZT1-response\n"+r.headers["X-ZT-Nonce"].encode()+b"\n"+raw,"sha256")
        return web.Response(body=raw,content_type="application/json",headers={"X-ZT-Reply":mac.hex()})

    async def ready(self,r):
        tenant,_,_=await self.auth(r)
        require(self.socket_count()<MAX_OPEN_SOCKETS)
        require(len(self.pool.get(tenant,{}))+self.opening.get(tenant,0)<MAX_TUNNELS
                and sum(map(len,self.pool.values()))+sum(self.opening.values())<MAX_TOTAL_TUNNELS)
        ws=web.WebSocketResponse(heartbeat=20,compress=False,max_msg_size=131072)
        self.opening[tenant]=self.opening.get(tenant,0)+1
        try:
            await ws.prepare(r)
        finally:
            self.opening[tenant]-=1
            if not self.opening[tenant]:
                del self.opening[tenant]
        if not self.active(tenant):
            await ws.close()
            return ws
        peers=self.pool.setdefault(tenant,{})
        peers[ws]=None
        try:
            async for msg in ws:
                client=peers.get(ws)
                if not client or msg.type!=WSMsgType.BINARY:
                    break
                self.traffic[tenant]=self.traffic.get(tenant,0)+len(msg.data)
                await client.send_bytes(msg.data)
        finally:
            client=peers.pop(ws,None)
            if client:
                await client.close()
        return ws

    async def multiplex(self,r):
        tenant,_,_=await self.auth(r)
        # Disabled on every gateway unless explicitly enabled by its operator.
        if not self.mux_enabled:
            raise web.HTTPNotFound()
        from h2link import Link,WIDTH
        require(self.socket_count()+WIDTH<=MAX_OPEN_SOCKETS)
        require(len(self.pool.get(tenant,{}))+self.opening.get(tenant,0)+WIDTH<=MAX_TUNNELS
                and sum(map(len,self.pool.values()))+sum(self.opening.values())+WIDTH<=MAX_TOTAL_TUNNELS)
        carrier=web.WebSocketResponse(heartbeat=20,compress=False,max_msg_size=131072)
        self.opening[tenant]=self.opening.get(tenant,0)+WIDTH
        try:
            await carrier.prepare(r)
        finally:
            self.opening[tenant]-=WIDTH
            if not self.opening[tenant]:
                del self.opening[tenant]
        if not self.active(tenant):
            await carrier.close()
            return carrier
        pool=self.pool.setdefault(tenant,{})
        self.carriers[carrier]=tenant
        link=Link(carrier.send_bytes,True)
        traffic=self.traffic

        class Channel:
            def __init__(self):
                self.closed=False
                self.stream=None
                self.down=None
                pool[self]=None

            async def send_str(self,value):
                if self.closed or value!="agent":
                    raise ConnectionError()
                self.stream=await link.open()
                self.down=asyncio.create_task(self.read(pool[self]))

            async def read(self,client):
                try:
                    async for data in self.stream:
                        traffic[tenant]=traffic.get(tenant,0)+len(data)
                        await asyncio.wait_for(client.send_bytes(data),20)
                except (OSError,asyncio.TimeoutError):
                    pass
                finally:
                    await client.close()

            async def send_bytes(self,data):
                await self.stream.send_bytes(data)

            async def close(self,**kwargs):
                if self.closed:
                    return
                self.closed=True
                client=pool.pop(self,None)
                if self.down and self.down is not asyncio.current_task():
                    self.down.cancel()
                    await asyncio.gather(self.down,return_exceptions=True)
                try:
                    if self.stream:
                        await self.stream.close()
                finally:
                    if not carrier.closed and not link.closed:
                        channels.discard(self)
                        channels.add(Channel())
                    if client and not client.closed:
                        await client.close()

        channels=set()
        try:
            await link.start()
            channels={Channel() for _ in range(WIDTH)}
            async for msg in carrier:
                if msg.type!=WSMsgType.BINARY:
                    break
                await link.receive(msg.data)
        finally:
            self.carriers.pop(carrier,None)
            await link.stop()
            await asyncio.gather(*(c.close() for c in list(channels)),return_exceptions=True)
        return carrier

    async def session(self,r):
        tenant,c,_=await self.auth(r,True)
        # A burst can briefly exhaust the warm reserve. Bound waiting and
        # re-check both network access and session limits after every yield.
        deadline=time.monotonic()+4
        while True:
            pool=self.pool.get(tenant,{})
            require(sum(s[2]==c["id"] for s in self.sessions.values())<6)
            available=[w for w,v in pool.items() if v is None and not w.closed]
            agent=next((w for w in available if hasattr(w,"stream")),available[0] if available else None)
            if agent is not None and self.socket_count()<MAX_OPEN_SOCKETS:
                break
            if (time.monotonic()>=deadline or self.waiting.get(tenant,0)>=MAX_PENDING
                    or sum(self.waiting.values())>=256):
                self.rejected[tenant]=self.rejected.get(tenant,0)+1
                raise web.HTTPServiceUnavailable(headers={"Retry-After":"2"})
            self.waiting[tenant]=self.waiting.get(tenant,0)+1
            try:
                await asyncio.sleep(0.10)
            finally:
                self.waiting[tenant]-=1
                if not self.waiting[tenant]:
                    del self.waiting[tenant]
            require(self.active(tenant) and self.one(
                "SELECT 1 FROM networks n JOIN clients x ON n.id=x.network WHERE n.id=? AND n.tenant=? AND n.live=1 AND x.id=? AND x.secret=?",c["network"],tenant,c["id"],c["secret"]))
        ws=web.WebSocketResponse(heartbeat=20,compress=False,max_msg_size=131072)
        pool[agent]=ws
        self.sessions[ws]=(tenant,c["network"],c["id"])
        try:
            await ws.prepare(r)
            await agent.send_str("agent")
            first=True
            async for msg in ws:
                if msg.type!=WSMsgType.BINARY or (first and not msg.data.startswith(b"\x16\x03")):
                    break
                first=False
                self.traffic[tenant]=self.traffic.get(tenant,0)+len(msg.data)
                await agent.send_bytes(msg.data)
        finally:
            self.sessions.pop(ws,None)
            await agent.close()
        return ws

    async def expire(self):
        dead={ws for ws,t in self.carriers.items() if not self.active(t)}
        for ws,(tenant,net,who) in list(self.sessions.items()):
            if not self.active(tenant) or not self.one("SELECT 1 FROM networks n JOIN clients c ON c.network=n.id WHERE n.tenant=? AND n.id=? AND n.live=1 AND c.id=?",tenant,net,who):
                dead.add(ws)
        for tenant,peers in list(self.pool.items()):
            if not self.active(tenant):
                dead.update(peers)
                if not peers:
                    self.pool.pop(tenant,None)
        if dead:
            await asyncio.gather(*(w.close() for w in dead),return_exceptions=True)

    async def watch(self,app):
        async def tick():
            while True:
                await asyncio.sleep(8)
                with self.db:
                    self.db.execute("DELETE FROM proofs WHERE expires<?",(now(),))
                    self.db.execute("DELETE FROM clients WHERE seen<?",(now()-90*86400,))
                    for tenant,count in self.traffic.items():
                        self.db.execute("UPDATE tenants SET traffic=traffic+? WHERE id=?",(count,tenant))
                    self.traffic.clear()
                await self.expire()
        task=asyncio.create_task(tick())
        yield
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)
        self.db.close()

    async def report(self,r):
        tenant,_,doc=await self.auth(r)
        require(doc.get("event") in ("planned","applied","rolled-back","failed"))
        version=doc.get("version")
        require(isinstance(version,str) and re.fullmatch(r"[0-9.~-]{1,40}",version))
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO reports VALUES(?,?,?,?)",
                            (tenant,doc["event"],version,now()))
        return web.json_response({"ok":True})

    def pilot_folder(self,tenant,version,default):
        """Explicit per-controller test lane. The client still verifies every signature."""
        policy=self.root/("pilot-"+tenant+".json")
        if not policy.exists():
            return default
        try:
            if policy.is_symlink() or policy.stat().st_size>2048:
                raise ValueError()
            item=json.loads(policy.read_bytes())
            if not isinstance(item,dict) or item.get("tenant")!=tenant:
                raise ValueError()
            if item.get("from")!=version or item.get("paused") is not False:
                return default
            seq=item["sequence"]
            if type(seq) is not int or not 1<=seq<=2147483647 or type(item["until"]) is not int:
                raise ValueError()
            if item["until"]<=now():
                return default
            folder=self.archive/f"controller-{seq}"
            if folder.is_symlink() or any((folder/k).is_symlink() or not (folder/k).is_file()
                    for k in ("release.json","release.sig","controller.deb")):
                raise ValueError()
            metadata=(folder/"release.json").read_bytes()
            if digest(metadata)!=item["manifest_sha256"]:
                raise ValueError()
            record=json.loads(metadata)
            if not isinstance(record,dict) or record.get("sequence")!=seq or record.get("channel")!="stable":
                raise ValueError()
            return folder
        except (ValueError,KeyError,OSError):
            raise web.HTTPServiceUnavailable(text="Pilot release unavailable.") from None

    async def feed(self,r):
        tenant,controller,_=await self.auth(r)
        name=r.match_info["name"]
        if name not in ("release.json","release.sig","controller.deb"):
            raise web.HTTPNotFound()
        default=controller_folder(controller["version"], self.root, self.archive)
        folder=self.pilot_folder(tenant,controller["version"],default)
        path=folder/name
        if not path.is_file():
            raise web.HTTPNotFound()
        return web.FileResponse(path,headers={"Cache-Control":"private, no-store"})

    async def operator(self,r):
        # Separate AF_UNIX listener, private group, kernel-verified web worker UID.
        import socket
        import struct
        sock=r.transport.get_extra_info("socket")
        require(sock.family==socket.AF_UNIX)
        _,uid,_=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        require(uid==int(os.environ["ZT_PORTAL_UID"]))
        if r.method=="POST":
            b=await r.json()
            tenant=b.get("id")
            require(valid(tenant,32) and self.one("SELECT 1 FROM tenants WHERE id=?",tenant))
            require(b.get("action") in ("revoke","restore","license"))
            with self.db:
                if b["action"]=="license":
                    require(type(b.get("days")) is int and 1<=b["days"]<=366)
                    self.db.execute("UPDATE tenants SET plan='Licensed',until=? WHERE id=?",
                                    (now()+b["days"]*86400,tenant))
                else:
                    self.db.execute("UPDATE tenants SET revoked=?,seen=0 WHERE id=?",(int(b["action"]=="revoke"),tenant))
                    self.db.execute("UPDATE networks SET live=0 WHERE tenant=?",(tenant,))
            await self.expire()
            return web.json_response({"ok":True})
        rows=[]
        for t in self.db.execute("SELECT id,version,started,until,seen,revoked,plan,traffic FROM tenants ORDER BY max(seen,started) DESC LIMIT 100"):
            tenant=t["id"]
            networks=[x[0] for x in self.db.execute("SELECT id FROM networks WHERE tenant=? AND live=1",(tenant,))]
            versions=[x[0] for x in self.db.execute("SELECT DISTINCT c.version FROM clients c JOIN networks n ON n.id=c.network WHERE n.tenant=? AND c.seen>?",(tenant,now()-86400))]
            report=self.one("SELECT event,version FROM reports WHERE tenant=?",tenant)
            rows.append(dict(t,update=" ".join(report) if report else "",online=bool(self.active(tenant)),networks=networks,versions=versions,
                             sockets=len(self.pool.get(tenant,{})),**self.availability(tenant),
                             clients=len({s[2] for s in self.sessions.values() if s[0]==tenant})))
        return web.json_response(rows)

    async def admin_site(self,app):
        if "ZT_PORTAL_UID" not in os.environ:
            yield
            return
        path="/run/zt-cloud/operator.sock"
        portal=web.Application(client_max_size=1024)
        portal.add_routes([web.get("/fleet",self.operator),web.post("/fleet",self.operator)])
        runner=web.AppRunner(portal,access_log=None)
        await runner.setup()
        await web.UnixSite(runner,path).start()
        os.chown(path,-1,int(os.environ["ZT_PORTAL_GID"]))
        os.chmod(path,0o660)
        try:
            yield
        finally:
            await runner.cleanup()

    def app(self):
        app=web.Application(client_max_size=8192)
        async def drain(_app):
            sockets=set(self.sessions)|set(self.carriers)
            for pool in self.pool.values():
                sockets.update(pool)
            await asyncio.gather(*(ws.close(code=1001) for ws in sockets),return_exceptions=True)
        app.on_shutdown.append(drain)
        app.cleanup_ctx.extend([self.watch,self.admin_site,self.replicate])
        app.add_routes([web.post("/snapshot",self.snapshot),web.post("/pulse",self.pulse),web.post("/report",self.report),web.post("/join",self.join),
            web.post("/resolve",self.resolve),web.get("/ready",self.ready),web.get("/multiplex",self.multiplex),web.get("/session",self.session),
            web.get("/feed/controller/stable/{name}",self.feed)])
        return app

if __name__=="__main__":
    web.run_app(Cloud().app(),path="/run/zt-cloud/service.sock",access_log=None,shutdown_timeout=4)
