"""Offline managed lab approval for an authenticated, pre-provisioned request."""

import base64
import json
import re
import time

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from invitation import issue


def approve(request, config, tenant, issuer, release_public_key, approver):
    """Return a short-lived approval. Call only after verifying the operator and tenant."""
    if not re.fullmatch("[a-z0-9][a-z0-9-]{1,39}", tenant):
        raise ValueError("Invalid tenant")
    if (
        config["mode"] != "nat"
        or config["active"] != "controller"
        or config.get("require_activation", True) is not True
        or set(request) != {"controller", "public", "pin_digest"}
        or not re.fullmatch("[a-f0-9]{16}", request["controller"])
        or request["pin_digest"] != config["pin_digest"]
        or request["public"] != config["controllers"]["controller"]
        or issuer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        != config["issuer"]
    ):
        raise ValueError("Request does not match the approved tenant")
    release_key = release_public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    approval_key = approver.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    if len({approval_key, release_key, config["issuer"], request["public"]}) != 4:
        raise ValueError("Use separate approval, release, issuer and controller keys")
    body = json.dumps(
        {
            "purpose": "zt-lab-managed-v1",
            "request": request,
            "tenant": tenant,
            "network": config["network"],
            "expires": int(time.time()) + 295,
            "release_key": release_key,
            "invitation": issue(config, "controllers", "controller", issuer),
        },
        separators=(",", ":"),
    ).encode()
    return {
        "body": base64.b64encode(body).decode(),
        "signature": approver.sign(body).hex(),
    }
