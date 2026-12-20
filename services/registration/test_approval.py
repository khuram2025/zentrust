"""End-to-end checks of the offline approval and inner gateway claim."""
import base64
import json
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from approval import approve
from invitation import verify


def public(private):
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.issuer, self.approver, self.release, self.client = [
            Ed25519PrivateKey.generate() for _ in range(4)
        ]
        self.request = {
            "controller": "1" * 16,
            "public": public(self.client),
            "pin_digest": "2" * 64,
        }
        self.config = {
            "network": "3" * 16,
            "controllers": {"controller": self.request["public"]},
            "issuer": public(self.issuer),
            "pin_digest": self.request["pin_digest"],
            "mode": "nat",
            "active": "controller",
        }

    def signed(self, request):
        return approve(
            request, self.config, "trial", self.issuer, self.release.public_key(), self.approver
        )

    def test_approval_is_bound_and_expires(self):
        envelope = self.signed(self.request)
        body = base64.b64decode(envelope["body"])
        self.approver.public_key().verify(bytes.fromhex(envelope["signature"]), body)
        doc = json.loads(body)
        self.assertEqual(doc["request"], self.request)
        self.assertEqual(doc["release_key"], public(self.release))
        now = int(time.time())
        self.assertTrue(now < doc["expires"] <= now + 300)
        verify(self.config, "controllers", "controller", doc["invitation"], now)
        with self.assertRaises(ValueError):
            verify(self.config, "controllers", "controller", doc["invitation"], now + 301)

    def test_mismatched_controller_and_pin(self):
        for key in ("public", "pin_digest"):
            with self.assertRaises(ValueError):
                self.signed({**self.request, key: "0" * 64})

    def test_key_separation(self):
        self.release = self.approver
        with self.assertRaises(ValueError):
            self.signed(self.request)
