"""Register the new active node only from the external fence coordinator."""

import hashlib
import hmac
import json
import secrets
import time

import requests


def handover(url, network, new, read_key, fenced, old):
    def send(who, path, doc=None):
        data = b"" if doc is None else json.dumps(doc, separators=(",", ":")).encode()
        method = "GET" if doc is None else "POST"
        stamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        canonical = "\n".join(
            ("ZT1", who, stamp, nonce, method, path, hashlib.sha256(data).hexdigest())
        ).encode()
        proof = hmac.digest(read_key(who), canonical, "sha256").hex()
        headers = {
            "X-ZT-ID": who,
            "X-ZT-Time": stamp,
            "X-ZT-Nonce": nonce,
            "X-ZT-Proof": proof,
            "Content-Type": "application/json",
        }
        with requests.Session() as s:
            s.trust_env = False
            result = s.request(
                method,
                url + path,
                data=data,
                headers=headers,
                allow_redirects=False,
                timeout=10,
            )
            if result.status_code != 200:
                raise RuntimeError("Directory rejected witness request")
            return result.json()

    if new == old or not url.startswith("https://") or not fenced(old):
        raise RuntimeError("Missing external fence")
    current = send("operator", "/status")
    if current["owner"] == new:
        return current["epoch"]
    if current["owner"] != old or not fenced(old):
        raise RuntimeError("Check previous owner")
    return send(
        "witness",
        "/transfer",
        {"old": old, "new": new, "epoch": current["epoch"], "network": network},
    )["epoch"]
