"""Test the release gates with disposable identities and synthetic payloads."""

import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path

from check_feed import validate
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from promote import promote


class Gates(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.pointer = self.root / "rollout.json"
        self.pointer.write_bytes(b'{"agent":{}}')
        self.now = int(time.time())
        self.signer = Ed25519PrivateKey.generate()
        self.approver = Ed25519PrivateKey.generate()
        self.meta = {}
        for ch in ("lab", "pilot", "stable"):
            path = self.root / "controller" / ch / "1"
            path.mkdir(parents=True)
            (path / "controller.deb").write_bytes(b"test")
            self.meta[ch] = json.dumps(
                {
                    "version": "1",
                    "sha256": hashlib.sha256(b"test").hexdigest(),
                    "channel": ch,
                    "product": "zentrust-controller",
                    "arch": "amd64",
                    "schema": 1,
                    "expires": self.now + 7 * 86400,
                    "sequence": 1,
                }
            ).encode()
            (path / "release.json").write_bytes(self.meta[ch])
            (path / "release.sig").write_bytes(self.signer.sign(self.meta[ch]))

    def step(self, ch, percent, **updates):
        req = {
            "version": "1",
            "channel": ch,
            "product": "zentrust-controller",
            "arch": "amd64",
            "schema": 1,
            "time": self.now,
            "percent": percent,
            "failure_rate": 0,
            "integrity_ok": True,
            "access_ok": True,
            "recovered": True,
            "previous_sha256": hashlib.sha256(self.pointer.read_bytes()).hexdigest(),
            "manifest_sha256": hashlib.sha256(self.meta[ch]).hexdigest(),
            "eligible": [str(i) for i in range(100)],
        }
        req.update(updates)
        raw = json.dumps(req).encode()
        policy = promote(
            self.root,
            raw,
            self.approver.sign(raw),
            self.signer.public_key(),
            self.approver.public_key(),
            self.now,
        )
        self.assertEqual(policy["agent"], {})
        self.pointer.write_text(json.dumps(policy))
        lane = "os" if req["product"] == "zentrust-os" else "controller"
        return set(policy[lane][ch]["cohort"])

    def test_os_approval_is_package_specific(self):
        self.step("lab", 100)
        old = json.loads(self.pointer.read_bytes())["controller"]
        folder = self.root / "os" / "lab" / "1"
        folder.mkdir(parents=True)
        (folder / "package.deb").write_bytes(b"test")
        record = json.loads(self.meta["lab"])
        record.update(
            product="zentrust-os", ubuntu="26.04", package="wget", standby_safe=False
        )
        blob = json.dumps(record).encode()
        self.meta["lab"] = blob
        (folder / "release.json").write_bytes(blob)
        (folder / "release.sig").write_bytes(self.signer.sign(blob))
        with self.assertRaises(ValueError):
            self.step(
                "lab", 100, product="zentrust-os", package="patch", ubuntu="26.04"
            )
        self.step("lab", 100, product="zentrust-os", package="wget", ubuntu="26.04")
        self.assertEqual(json.loads(self.pointer.read_bytes())["controller"], old)

    def test_staged(self):
        self.step("lab", 100)
        with self.assertRaises(ValueError):
            self.step("pilot", 100)
        self.now += 86400
        self.step("pilot", 100)
        self.now += 86400
        with self.assertRaises(ValueError):
            self.step("stable", 100)
        initial = self.step("stable", 5)
        self.now += 86400
        with self.assertRaises(ValueError):
            self.step("stable", 25, failure_rate=0.02)
        middle = self.step("stable", 25)
        self.now += 86400
        final = self.step("stable", 100)
        self.assertTrue(initial < middle < final)
        self.assertEqual(
            [len(group) for group in (initial, middle, final)], [5, 25, 100]
        )

    def test_reject(self):
        for invalid in (
            {"integrity_ok": False},
            {"recovered": False},
            {"access_ok": False},
            {"previous_sha256": "changed"},
        ):
            with self.assertRaises(ValueError):
                self.step("lab", 100, **invalid)
        original = self.approver
        self.approver = self.signer
        with self.assertRaises(ValueError):
            self.step("lab", 100)
        self.approver = original
        path = self.root / "controller" / "lab" / "1"
        (path / "controller.deb").write_bytes(b"altered")
        with self.assertRaises(ValueError):
            self.step("lab", 100)
        (path / "release.sig").write_bytes(b"invalid")
        with self.assertRaises(InvalidSignature):
            self.step("lab", 100)

    def test_check(self):
        pub = self.signer.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

        def check(raw):
            return validate(raw, self.signer.sign(raw), pub, "lab", "amd64", 1, "1")

        self.assertIn("current", check(self.meta["lab"]))
        with self.assertRaises(ValueError):
            check(self.meta["stable"])
        for kwargs in (
            {"arch": "arm64"},
            {"product": "other"},
            {"sequence": 0},
            {"expires": self.now - 1},
        ):
            with self.assertRaises(ValueError):
                check(json.dumps({**json.loads(self.meta["lab"]), **kwargs}).encode())
