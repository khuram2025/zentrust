"""Exercise the actual directory and WebSockets on ephemeral loopback sockets."""

import hashlib
import hmac
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from gateway import Gateway, fleet
from invitation import issue
from witness import handover


class Directory(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.nodes = {k: Ed25519PrivateKey.generate() for k in "ab"}
        self.keys = {
            k: secrets.token_bytes(32)
            for k in ("member", "operator", "portal", "witness")
        }
        self.network = secrets.token_hex(8)
        self.record = {
            "network": self.network,
            "epoch": 1,
            "seq": 1,
            "pin_digest": secrets.token_hex(32),
            "mode": "nat",
            "version": "1",
        }
        self.cfg = {
            "require_activation": False,
            "network": self.network,
            "epoch": 1,
            "active": "a",
            "mode": "nat",
            "pin_digest": self.record["pin_digest"],
            "direct": "https://controller.example.invalid:8443",
            "controllers": {
                k: v.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                for k, v in self.nodes.items()
            },
            "members": {"member": self.keys["member"].hex()},
            "operators": {"operator": self.keys["operator"].hex()},
            "witness": {"witness": self.keys["witness"].hex()},
            "portal": {"portal": self.keys["portal"].hex()},
        }
        await self.start()

    async def start(self):
        self.g = Gateway(dict(self.cfg), self.base / "db", self.base)
        self.c = TestClient(TestServer(self.g.app()))
        await self.c.start_server()
        self.addAsyncCleanup(self.c.close)

    def headers(self, who, path, data=b"", nonce=None, age=0):
        method = "POST" if data else "GET"
        stamp = str(int(time.time()) - age)
        nonce = nonce or secrets.token_hex(16)
        msg = "\n".join(
            ("ZT1", who, stamp, nonce, method, path, hashlib.sha256(data).hexdigest())
        ).encode()
        proof = (
            self.nodes[who].sign(msg)
            if who in self.nodes
            else hmac.digest(self.keys[who], msg, "sha256")
        )
        return {
            "X-ZT-ID": who,
            "X-ZT-Time": stamp,
            "X-ZT-Nonce": nonce,
            "X-ZT-Proof": proof.hex(),
            "Content-Type": "application/json",
        }

    async def call(self, who, path, doc=None, expected=200, **kwargs):
        data = json.dumps(doc).encode() if doc is not None else b""
        headers = self.headers(who, path, data, **kwargs)
        r = await self.c.request(
            "POST" if data else "GET", path, data=data, headers=headers
        )
        body = await r.read()
        self.assertEqual(r.status, expected)
        if path == "/resolve" and expected == 200:
            msg = b"ZT1-response\n" + headers["X-ZT-Nonce"].encode() + b"\n" + body
            self.assertEqual(
                r.headers["X-ZT-Reply"],
                hmac.digest(self.keys[who], msg, "sha256").hex(),
            )
        return body

    async def test_multi_tenant(self):
        import copy

        parent = copy.deepcopy(self.cfg)
        primary = Ed25519PrivateKey.generate()
        other = Ed25519PrivateKey.generate()
        parent.update(
            require_activation=True,
            issuer=primary.public_key().public_bytes_raw().hex(),
        )
        secondary = copy.deepcopy(parent)
        secondary.update(
            network=secrets.token_hex(8),
            issuer=other.public_key().public_bytes_raw().hex(),
        )
        parent["tenants"] = {"second": secondary}
        with self.assertRaises(ValueError):
            fleet(parent, self.base, self.base)
        for group in ("members", "controllers", "witness", "portal", "operators"):
            secondary[group] = {k: secrets.token_hex(32) for k in secondary[group]}
        private = Ed25519PrivateKey.generate()
        secondary["controllers"]["a"] = private.public_key().public_bytes_raw().hex()
        root = self.base / "tenants" / "second"
        root.mkdir(parents=True)
        for folder in (root, self.base):
            (folder / "rollout.json").write_text("{}")
        await self.c.close()
        self.c = TestClient(TestServer(fleet(parent, self.base, self.base)))
        await self.c.start_server()
        self.addAsyncCleanup(self.c.close)
        await self.call("a", "/activate", issue(parent, "controllers", "a", primary))
        await self.call("a", "/lease", self.record)
        await self.call("portal", "/control", {"action": "pause"})
        old = self.nodes["a"]
        other_member = bytes.fromhex(secondary["members"]["member"])

        async def tenant(who, path, obj, code):
            data = json.dumps(obj).encode() if obj else b""
            res = await self.c.request(
                "POST" if obj else "GET",
                "/tenants/second" + path,
                data=data,
                headers=self.headers(who, path, data),
            )
            await res.read()
            self.assertEqual(res.status, code)
            return await res.json() if code == 200 else None

        await tenant("a", "/authority", None, 403)
        await tenant("operator", "/status", None, 403)
        self.nodes["a"] = private
        await tenant("a", "/activate", issue(parent, "controllers", "a", primary), 403)
        await tenant("a", "/activate", issue(secondary, "controllers", "a", other), 200)
        await tenant("a", "/lease", self.record, 403)
        await tenant(
            "a", "/lease", dict(self.record, network=secondary["network"]), 200
        )
        await self.call("a", "/authority", expected=403)
        self.nodes["a"] = old
        self.keys["member"] = other_member
        await tenant(
            "member", "/activate", issue(secondary, "members", "member", other), 200
        )
        await self.call("member", "/resolve", {"network": self.network}, 403)
        self.keys["operator"] = bytes.fromhex(secondary["operators"]["operator"])
        self.assertFalse((await tenant("operator", "/status", None, 200))["held"])
        self.assertTrue(self.base.joinpath("tenant-second.db").exists())

    async def test_activation(self):
        from unittest.mock import patch

        signer = Ed25519PrivateKey.generate()
        self.cfg.update(
            issuer=signer.public_key().public_bytes_raw().hex(), require_activation=True
        )
        self.g.config.update(self.cfg)
        await self.call("a", "/authority", expected=403)
        claim = issue(self.cfg, "controllers", "a", signer)
        member = issue(self.cfg, "members", "member", signer)
        with patch("invitation.time.time", return_value=time.time() - 301):
            expired = issue(self.cfg, "controllers", "a", signer)
        await self.call("a", "/activate", expired, 403)
        await self.call("a", "/activate", dict(claim, signature="00"), 403)
        await self.call("b", "/activate", claim, 403)
        await self.call("a", "/activate", claim)
        await self.call("member", "/activate", member)
        await self.c.close()
        await self.start()
        await self.call("a", "/activate", claim, 403)
        await self.call("a", "/authority")
        await self.call("member", "/resolve", {"network": self.network}, 503)
        self.g.config["generations"] = {"a": 2}
        await self.call("a", "/authority", expected=403)
        await self.call("a", "/activate", claim, 403)
        await self.call(
            "a", "/activate", issue(self.g.config, "controllers", "a", signer)
        )
        await self.call("a", "/authority")

    async def test_role_pin_and_replay(self):
        await self.call("member", "/lease", self.record, 403)
        await self.call("a", "/lease", dict(self.record, pin_digest="bad"), 403)
        await self.call("a", "/lease", dict(self.record, unexpected=1), 403)
        await self.call("a", "/lease", self.record, 403, age=90)
        nonce = secrets.token_hex(16)
        await self.call("a", "/lease", self.record, nonce=nonce)
        await self.c.close()
        await self.start()
        await self.call("a", "/lease", self.record, 403, nonce=nonce)
        await self.call("a", "/lease", self.record, 409)

    async def test_fenced_transfer(self):
        with self.assertRaises(RuntimeError):
            handover(
                "https://example.invalid", self.network, "b", None, lambda _: False, "a"
            )
        await self.call("a", "/lease", self.record)
        switch = {"network": self.network, "epoch": 1, "old": "a", "new": "b"}
        await self.call("operator", "/transfer", switch, 403)
        await self.call("witness", "/transfer", switch)
        await self.c.close()
        await self.start()
        await self.call("witness", "/transfer", switch, 409)
        await self.call("a", "/authority", expected=403)
        await self.call("a", "/lease", dict(self.record, epoch=2), 403)
        await self.call("b", "/lease", dict(self.record, epoch=2))

    async def test_direct_and_expiry(self):
        self.g.config["mode"] = "direct"
        await self.call("a", "/lease", dict(self.record, mode="direct"))
        doc = {"network": self.network}
        await self.call("member", "/resolve", {"network": "unknown"}, 403)
        result = await self.call("member", "/resolve", doc)
        self.assertEqual(json.loads(result)["endpoint"], self.cfg["direct"])
        self.g.db.execute("UPDATE lease SET until=0")
        await self.call("member", "/resolve", doc, 503)

    async def test_tunnel(self):
        doc = {"network": self.network}
        await self.call("a", "/lease", self.record)
        await self.call("member", "/resolve", doc, 503)
        async with self.c.ws_connect(
            "/ready", headers=self.headers("a", "/ready")
        ) as server:
            result = await self.call("member", "/resolve", doc)
            self.assertEqual(json.loads(result)["endpoint"], "/session")
            async with self.c.ws_connect(
                "/session", headers=self.headers("member", "/session")
            ) as client:
                self.assertEqual(await server.receive_str(timeout=2), "agent")
                await self.call("member", "/resolve", doc, 503)
                for sender, receiver in ((client, server), (server, client)):
                    payload = secrets.token_bytes(32768)
                    await sender.send_bytes(payload)
                    self.assertEqual(await receiver.receive_bytes(timeout=2), payload)

    async def test_agent_pause_does_not_stop_controller(self):
        policy = {}
        for product, consumer in (
            ("controller", "a"),
            ("agent", "member"),
            ("os", "a"),
        ):
            folder = self.base / product / "lab" / "1"
            folder.mkdir(parents=True)
            (folder / "release.json").write_text("{}")
            policy[product] = {
                "lab": {
                    "version": "1",
                    "paused": False,
                    "until": time.time() + 3600,
                    "cohort": [consumer],
                }
            }
        (self.base / "rollout.json").write_text(json.dumps(policy))
        os_path = "/feed/os/lab/release.json"
        await self.call("member", os_path, expected=403)
        await self.call("a", os_path)
        await self.call("portal", "/control", {"action": "pause", "product": "os"})
        await self.call("a", os_path, expected=404)
        route = "/feed/agent/lab/release.json"
        await self.call("member", route)
        await self.call(
            "portal", "/control", {"action": "pause", "product": "other"}, 400
        )
        await self.call("portal", "/control", {"action": "pause", "product": "agent"})
        await self.call("member", route, expected=404)
        await self.call("a", "/feed/controller/lab/release.json")
        await self.call("portal", "/control", {"action": "resume", "product": "agent"})
        await self.call("member", route)

    async def test_cohorts_and_emergency_pause(self):
        path = "/feed/controller/lab/release.json"
        folder = self.base / "controller" / "lab" / "1"
        folder.mkdir(parents=True)
        (folder / "release.json").write_text("{}")
        rule = {
            "version": "1",
            "paused": False,
            "until": int(time.time()) + 3600,
            "cohort": ["a"],
        }

        def publish():
            (self.base / "rollout.json").write_text(
                json.dumps({"controller": {"lab": rule}})
            )

        publish()
        await self.call("member", path, expected=403)
        await self.call("a", path)
        await self.call("b", path, expected=404)
        await self.call("a", path.replace("lab", "stable"), expected=404)
        await self.call("member", path.replace("controller", "agent"), expected=404)
        await self.call("operator", "/control", {"action": "pause"}, 403)
        await self.call("portal", "/control", {"action": "pause"})
        await self.c.close()
        await self.start()
        await self.call("a", path, expected=404)
        await self.call("portal", "/control", {"action": "resume"})
        await self.call("a", path)
        rule["until"] = 0
        publish()
        await self.call("a", path, expected=404)
