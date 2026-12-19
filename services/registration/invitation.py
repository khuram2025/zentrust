"""Issue a single-use claim for an already provisioned key. Keep issuer offline."""

import hashlib
import json
import secrets
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def binding(config, role, subject):
    if role not in ("controllers", "members"):
        raise ValueError("Unexpected role")
    digest = hashlib.sha256(bytes.fromhex(config[role][subject])).hexdigest()
    attrs = [
        "ZenTrust-activation-v1",
        config["network"],
        config["pin_digest"],
        role,
        subject,
        digest,
        config.get("generations", {}).get(subject, 1),
    ]
    return hashlib.sha256(json.dumps(attrs, separators=(",", ":")).encode()).hexdigest()


def issue(config, role, subject, private):
    body = {
        "binding": binding(config, role, subject),
        "issued": int(time.time()),
        "id": secrets.token_hex(16),
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return {"claim": encoded.hex(), "signature": private.sign(encoded).hex()}


def verify(config, role, subject, envelope, now):
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(config["issuer"]))
    raw = bytes.fromhex(envelope["claim"])
    key.verify(bytes.fromhex(envelope["signature"]), raw)
    record = json.loads(raw)
    if (
        record["binding"] != binding(config, role, subject)
        or not 0 <= now - record["issued"] < 300
    ):
        raise ValueError("Invalid claim")
    return record["binding"], record["id"]
