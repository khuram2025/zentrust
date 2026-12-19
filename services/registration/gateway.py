"""Isolated tenant registration gateways behind one HTTPS reverse proxy."""

import asyncio
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from collections import Counter
from pathlib import Path

from aiohttp import WSMsgType, web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __name__ == "__main__":
    # Python isolated mode excludes the root-owned application directory.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
from invitation import binding, verify


class Gateway:
    def __init__(self, config, state, releases, prefix=""):
        self.config = config
        self.prefix = prefix
        self.releases = releases
        self.db = sqlite3.connect(state)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS nonces (subject TEXT, nonce TEXT, at INTEGER, PRIMARY KEY(subject,nonce));
        CREATE INDEX IF NOT EXISTS expires ON nonces(at);
        CREATE TABLE IF NOT EXISTS lease (network TEXT PRIMARY KEY, epoch INTEGER, seq INTEGER,
          owner TEXT, until INTEGER, mode TEXT, version TEXT);
        CREATE TABLE IF NOT EXISTS events (at INTEGER, subject TEXT, event TEXT, version TEXT);
        CREATE TABLE IF NOT EXISTS activations (binding TEXT PRIMARY KEY, claim TEXT UNIQUE, activated INTEGER);
        """)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS authority(network TEXT PRIMARY KEY, owner TEXT, epoch INTEGER)"
        )
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO authority VALUES(?,?,?)",
                (config["network"], config["active"], config["epoch"]),
            )
        config["active"], config["epoch"] = self.db.execute(
            "SELECT owner,epoch FROM authority WHERE network=?", (config["network"],)
        ).fetchone()
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS holds (target TEXT PRIMARY KEY, paused INTEGER)"
        )
        self.waiting = {}
        self.connections = Counter()
        self.total = Counter()

    def event(self, subject, event, version=""):
        with self.db:
            self.db.execute(
                "INSERT INTO events VALUES(?,?,?,?)",
                (int(time.time()), subject, event, version),
            )
            self.db.execute(
                "DELETE FROM events WHERE rowid <= (SELECT MAX(rowid)-2000 FROM events)"
            )

    async def activate(self, req):
        subject = req.headers.get("X-ZT-ID", "")
        role = "controllers" if subject in self.config["controllers"] else "members"
        who = await self.authenticate(req, role, activating=True)
        now = int(time.time())
        try:
            record, token = verify(self.config, role, who, await req.json(), now)
            with self.db:
                self.db.execute(
                    "INSERT INTO activations VALUES(?,?,?)", (record, token, now)
                )
        except (
            KeyError,
            TypeError,
            ValueError,
            InvalidSignature,
            sqlite3.IntegrityError,
        ):
            raise web.HTTPForbidden() from None
        self.event(who, "activated")
        return web.json_response({"activated": True})

    async def authenticate(self, req, role, activating=False):
        who, stamp, nonce, signature = [
            req.headers.get("X-ZT-" + name, "")
            for name in ("ID", "Time", "Nonce", "Proof")
        ]
        key = self.config[role].get(who)
        now = int(time.time())
        if (
            not key
            or req.query_string
            or not re.fullmatch(r"[0-9]{10}", stamp)
            or abs(int(stamp) - now) > 45
            or not re.fullmatch("[0-9a-f]{32}", nonce)
            or req.headers.get("Origin")
            or req.headers.get("Content-Encoding")
        ):
            raise web.HTTPForbidden()
        body = await req.read()
        signed = "\n".join(
            (
                "ZT1",
                who,
                stamp,
                nonce,
                req.method,
                req.path.removeprefix(self.prefix),
                hashlib.sha256(body).hexdigest(),
            )
        ).encode()
        try:
            if role == "controllers":
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                    bytes.fromhex(signature), signed
                )
            elif not hmac.compare_digest(
                hmac.digest(bytes.fromhex(key), signed, "sha256"),
                bytes.fromhex(signature),
            ):
                raise InvalidSignature
            with self.db:
                self.db.execute("DELETE FROM nonces WHERE at<?", (now - 100,))
                self.db.execute("INSERT INTO nonces VALUES(?,?,?)", (who, nonce, now))
        except (InvalidSignature, ValueError, sqlite3.IntegrityError):
            raise web.HTTPForbidden()
        if (
            not activating
            and role in ("controllers", "members")
            and self.config.get("require_activation", True)
            and not self.db.execute(
                "SELECT 1 FROM activations WHERE binding=?",
                (binding(self.config, role, who),),
            ).fetchone()
        ):
            raise web.HTTPForbidden()
        return who

    def current(self):
        cfg = self.config
        row = self.db.execute(
            "SELECT owner,mode,until FROM lease WHERE network=? AND epoch=? AND until>?",
            (cfg["network"], cfg["epoch"], int(time.time())),
        ).fetchone()
        if not row or row[0] != cfg["active"] or row[1] != cfg["mode"]:
            raise web.HTTPServiceUnavailable()
        return row

    async def authority(self, req):
        who = await self.authenticate(req, "controllers")
        if who != self.config["active"]:
            raise web.HTTPForbidden()
        return web.json_response({"epoch": self.config["epoch"]})

    async def transfer(self, req):
        await self.authenticate(req, "witness")
        doc = await req.json()
        cfg = self.config
        if (
            not isinstance(doc, dict)
            or doc.get("network") != cfg["network"]
            or doc.get("epoch") != cfg["epoch"]
            or doc.get("old") != cfg["active"]
            or not isinstance(doc.get("new"), str)
            or doc["new"] not in cfg["controllers"]
            or doc["new"] == cfg["active"]
        ):
            raise web.HTTPConflict()
        with self.db:
            changed = self.db.execute(
                "UPDATE authority SET owner=?,epoch=epoch+1 WHERE network=? AND epoch=? AND owner=?",
                (doc["new"], cfg["network"], cfg["epoch"], cfg["active"]),
            ).rowcount
            if not changed:
                raise web.HTTPConflict()
        cfg["epoch"] += 1
        cfg["active"] = doc["new"]
        self.event(cfg["active"], "fenced-handover", str(cfg["epoch"]))
        await asyncio.gather(
            *(w.close() for w in list(self.waiting)), return_exceptions=True
        )
        return web.json_response({"epoch": cfg["epoch"]})

    async def register(self, req):
        who = await self.authenticate(req, "controllers")
        cfg = self.config
        record = await req.json()
        if (
            not isinstance(record, dict)
            or who != cfg["active"]
            or set(record)
            != {"network", "epoch", "seq", "pin_digest", "version", "mode"}
            or record["network"] != cfg["network"]
            or record["epoch"] != cfg["epoch"]
            or record["pin_digest"] != cfg["pin_digest"]
            or record["mode"] != cfg["mode"]
            or type(record["seq"]) is not int
            or not 0 < record["seq"] < 2**63
            or not isinstance(record["version"], str)
            or not re.fullmatch(r"[0-9a-zA-Z.+~_-]{1,64}", record["version"])
        ):
            raise web.HTTPForbidden()
        until = int(time.time()) + 180
        with self.db:
            accepted = self.db.execute(
                """INSERT INTO lease VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(network) DO UPDATE SET epoch=excluded.epoch,seq=excluded.seq,owner=excluded.owner,
                until=excluded.until,mode=excluded.mode,version=excluded.version
                WHERE excluded.epoch>lease.epoch OR
                (excluded.epoch=lease.epoch AND excluded.owner=lease.owner AND excluded.seq>lease.seq)""",
                (
                    cfg["network"],
                    cfg["epoch"],
                    record["seq"],
                    who,
                    until,
                    record["mode"],
                    record["version"],
                ),
            ).rowcount
        if accepted != 1:
            raise web.HTTPConflict()
        return web.json_response({"expires": until, "epoch": cfg["epoch"]})

    async def resolve(self, req):
        who = await self.authenticate(req, "members")
        if await req.json() != {"network": self.config["network"]}:
            raise web.HTTPForbidden()
        _, mode, until = self.current()
        if mode == "nat" and not any(
            peer is None and not w.closed for w, peer in self.waiting.items()
        ):
            raise web.HTTPServiceUnavailable()
        self.total["lookups"] += 1
        doc = {
            "network": self.config["network"],
            "mode": mode,
            "expires": until,
            "epoch": self.config["epoch"],
            "pin_digest": self.config["pin_digest"],
            "endpoint": "/session" if mode == "nat" else self.config["direct"],
        }
        data = json.dumps(doc, separators=(",", ":")).encode()
        proof = hmac.digest(
            bytes.fromhex(self.config["members"][who]),
            b"ZT1-response\n" + req.headers["X-ZT-Nonce"].encode() + b"\n" + data,
            "sha256",
        )
        return web.Response(
            body=data,
            content_type="application/json",
            headers={"X-ZT-Reply": proof.hex()},
        )

    async def ready(self, req):
        who = await self.authenticate(req, "controllers")
        epoch = self.config["epoch"]
        if self.current()[:2] != (who, "nat") or len(self.waiting) >= 12:
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(heartbeat=20, compress=False, max_msg_size=131072)
        await ws.prepare(req)
        if self.config["epoch"] != epoch or len(self.waiting) >= 12:
            await ws.close()
            return ws
        # Only this handler reads the controller socket. Session writes the other direction.
        self.waiting[ws] = None
        try:
            async for msg in ws:
                peer = self.waiting.get(ws)
                if peer is None or msg.type != WSMsgType.BINARY:
                    break
                await peer.send_bytes(msg.data)
        finally:
            peer = self.waiting.pop(ws, None)
            if peer is not None:
                await peer.close()
            await ws.close()
        return ws

    async def session(self, req):
        who = await self.authenticate(req, "members")
        if self.current()[1] != "nat" or self.connections[who] >= 8:
            raise web.HTTPForbidden()
        upstream = next(
            (w for w, v in self.waiting.items() if v is None and not w.closed), None
        )
        if upstream is None:
            raise web.HTTPServiceUnavailable()
        ws = web.WebSocketResponse(heartbeat=20, compress=False, max_msg_size=131072)
        self.waiting[upstream] = ws
        self.connections[who] += 1
        try:
            await ws.prepare(req)
            if self.waiting.get(upstream) is not ws or upstream.closed:
                return ws
            await upstream.send_str("agent")
            self.total[who] += 1
            async for msg in ws:
                if msg.type != WSMsgType.BINARY:
                    break
                await upstream.send_bytes(msg.data)
        finally:
            self.connections[who] -= 1
            await upstream.close()
            if ws.prepared:
                await ws.close()
        return ws

    async def expire(self, app):
        async def watch():
            while True:
                await asyncio.sleep(5)
                try:
                    self.current()
                except web.HTTPServiceUnavailable:
                    await asyncio.gather(
                        *(w.close() for w in list(self.waiting)), return_exceptions=True
                    )

        t = asyncio.create_task(watch())
        yield
        t.cancel()
        await asyncio.gather(t, return_exceptions=True)
        await asyncio.gather(
            *(w.close() for w in list(self.waiting)), return_exceptions=True
        )
        self.db.close()

    def held(self, product="controller"):
        row = self.db.execute(
            "SELECT paused FROM holds WHERE target=?", (product + "/lab",)
        ).fetchone()
        return bool(row and row[0])

    async def control(self, req):
        who = await self.authenticate(req, "portal")
        doc = await req.json()
        if (
            not isinstance(doc, dict)
            or set(doc) - {"action", "product"}
            or doc.get("action") not in ("pause", "resume")
            or doc.get("product", "controller") not in ("controller", "agent", "os")
        ):
            raise web.HTTPBadRequest()
        product = doc.get("product", "controller")
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO holds VALUES(?,?)",
                (product + "/lab", int(doc["action"] == "pause")),
            )
        self.event(who, product + "-" + doc["action"])
        return web.json_response({"held": self.held(product)})

    async def feed(self, req):
        target = req.match_info["product"]
        who = await self.authenticate(
            req, "controllers" if target in ("controller", "os") else "members"
        )
        channel = req.match_info["channel"]
        name = req.match_info["name"]
        policy = json.loads((self.releases / "rollout.json").read_bytes())
        rule = policy.get(target, {}).get(channel, {})
        if (
            (channel == "lab" and self.held(target))
            or rule.get("paused", True)
            or who not in rule.get("cohort", [])
            or not re.fullmatch("[a-zA-Z0-9._+~-]{1,64}", rule.get("version", ""))
            or rule["version"].startswith(".")
            or rule.get("until", 0) <= time.time()
        ):
            raise web.HTTPNotFound()
        if name not in (
            "release.json",
            "release.sig",
            {"agent": "agent.msi", "controller": "controller.deb", "os": "package.deb"}[
                target
            ],
        ):
            raise web.HTTPNotFound()
        f = self.releases / target / channel / rule["version"] / name
        if not f.is_file() or f.is_symlink():
            raise web.HTTPNotFound()
        self.event(who, "fetch-" + target + "-" + name, rule["version"])
        return web.FileResponse(f)

    async def report(self, req):
        who = await self.authenticate(req, "controllers")
        obj = await req.json()
        if (
            not isinstance(obj, dict)
            or obj.get("event")
            not in ("planned", "applied", "failed", "rolled-back", "verified")
            or not isinstance(obj.get("version"), str)
            or not re.fullmatch("[0-9a-zA-Z._+~-]{1,64}", obj["version"])
        ):
            raise web.HTTPBadRequest()
        self.event(who, obj["event"], obj["version"])
        return web.json_response({"ok": True})

    async def status(self, req):
        await self.authenticate(req, "operators")
        row = self.db.execute(
            "SELECT owner,epoch,until,mode,version FROM lease WHERE network=?",
            (self.config["network"],),
        ).fetchone()
        release = (
            json.loads((self.releases / "rollout.json").read_bytes())
            .get("controller", {})
            .get("lab", {})
        )
        return web.json_response(
            {
                "release": release,
                "held": self.held(),
                "os_held": self.held("os"),
                "os": json.loads((self.releases / "rollout.json").read_bytes())
                .get("os", {})
                .get("lab", {}),
                "agent_held": self.held("agent"),
                "agent": json.loads((self.releases / "rollout.json").read_bytes())
                .get("agent", {})
                .get("lab", {}),
                "lease": row,
                "owner": self.config["active"],
                "epoch": self.config["epoch"],
                "available": sum(x is None for x in self.waiting.values()),
                "connections": dict(self.connections),
                "total": dict(self.total),
                "events": self.db.execute(
                    "SELECT * FROM events ORDER BY rowid DESC LIMIT 20"
                ).fetchall(),
            }
        )

    def app(self):
        app = web.Application(client_max_size=4096)
        app.cleanup_ctx.append(self.expire)
        app.add_routes(
            [
                web.post("/activate", self.activate),
                web.post("/lease", self.register),
                web.get("/authority", self.authority, allow_head=False),
                web.post("/transfer", self.transfer),
                web.post("/resolve", self.resolve),
                web.get("/ready", self.ready, allow_head=False),
                web.get("/session", self.session, allow_head=False),
                web.get(
                    "/feed/{product:controller|agent|os}/{channel:lab|pilot|stable}/{name}",
                    self.feed,
                    allow_head=False,
                ),
                web.post("/report", self.report),
                web.post("/control", self.control),
                web.get("/status", self.status, allow_head=False),
            ]
        )
        return app


def fleet(config, state_dir, releases):
    """Each registered tenant has its own authority, identity keys, feed and socket pool."""
    tenants = config.get("tenants", {})
    seen = set()
    networks = set()
    for name, cfg in [("", config), *tenants.items()]:
        if name in tenants and not re.fullmatch("[a-z0-9][a-z0-9-]{1,39}", name):
            raise ValueError("Invalid tenant slug")
        if cfg["network"] in networks or not cfg.get("require_activation", True):
            raise ValueError("Expected unique, activation-protected networks")
        networks.add(cfg["network"])
        keys = {bytes.fromhex(cfg["issuer"])}
        for group in ("controllers", "members", "witness", "operators", "portal"):
            for subject, value in cfg[group].items():
                key = bytes.fromhex(value)
                if group == "portal" and cfg["operators"].get(subject) == value:
                    continue
                if len(key) != 32 or key in keys:
                    raise ValueError("Invalid or reused identity key")
                keys.add(key)
        if keys & seen:
            raise ValueError("Identity keys cannot be shared across tenants")
        seen.update(keys)
    primary = Gateway(config, state_dir / "state.db", releases).app()
    for slug, cfg in tenants.items():
        prefix = "/tenants/" + slug
        child = Gateway(
            cfg,
            state_dir / ("tenant-" + slug + ".db"),
            releases / "tenants" / slug,
            prefix,
        )
        primary.add_subapp(prefix, child.app())
    return primary


if __name__ == "__main__":
    config = json.loads(
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "gateway.json").read_bytes()
    )
    application = fleet(
        config,
        Path(os.environ["STATE_DIRECTORY"]),
        Path("/opt/zentrust-gateway/releases"),
    )
    web.run_app(
        application,
        path="/run/zentrust-gateway/gateway.sock",
        access_log=None,
        handler_cancellation=True,
        shutdown_timeout=5,
        print=None,
    )
