"""Fixed-origin check-in for owner-enrolled standalone evaluation appliances."""

import fcntl
import grp
import hashlib
import http.client
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operations as op

IDENTITY = op.STATE / "directory-device.json"
VIEW = op.ETC / "directory-state.json"
ENABLED = op.ETC / "directory-enabled"
MSI_HASH = "1f1edb184b7870b7902c740ec273cba0bf62a7b837efd431855e034622565f7a"
TARGET = Path("/var/lib/zentrust/installers")


def publish(view):
    op.atomic(VIEW, json.dumps(view).encode(), 0o640)
    os.chown(VIEW, 0, grp.getgrnam("zentrust").gr_gid)


def contact(doc, package=False):
    c = http.client.HTTPSConnection("zentryc.com", timeout=15)
    try:
        c.request(
            "POST",
            "/zentrust/api/v1/check-in/",
            json.dumps(doc).encode(),
            {
                "Content-Type": "application/json",
                "User-Agent": "ZenTrust-Appliance/0.0.39",
            },
        )
        r = c.getresponse()
        op.require(r.status == 200, "Directory request denied")
        body = r.read(3715073 if package else 4097)
        if package:
            op.require(
                len(body) == 3715072 and hashlib.sha256(body).hexdigest() == MSI_HASH,
                "Incorrect package",
            )
            return body
        op.require(len(body) <= 4096, "Directory response too large")
        return json.loads(body)
    finally:
        c.close()


def perform(action, activation=None):
    op.require(
        ENABLED.is_file() and not (op.ETC / "ha-address").exists(), "Standalone only"
    )
    import automatic
    if automatic.MODE.is_file():
        return automatic.update(action, publish)
    addr = op.read(ENABLED)
    view = json.loads(op.read(VIEW, "{}"))
    if not IDENTITY.exists():
        op.require(action == "register-controller", "Register first")
        op.atomic(IDENTITY, json.dumps({"device": secrets.token_hex(32)}).encode())
    doc = json.loads(IDENTITY.read_bytes())
    doc.update(
        action=action,
        address=addr,
        version=op.output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller"),
    )
    if action == "register-controller":
        op.require(
            not view.get("connected")
            and re.fullmatch("[0-9a-f]{32}", (activation or "").lower()),
            "Invalid code",
        )
        doc["activation"] = activation.lower()
        doc["pin"] = op.read(op.STATE / "device.pin")
    if action == "fetch-agent":
        op.require(view.get("connected") and view.get("agent"), "Approval required")
        data = contact(doc, True)
        op.run(
            "runuser",
            "-u",
            "zentrust",
            "--",
            "/usr/bin/python3",
            "-IB",
            __file__,
            "store",
            input=data,
        )
        op.run("systemctl", "restart", "zentrust-controller")
        publish({**view, "installed": True})
        return "MSI verified. Open Devices to download."
    reply = contact(doc)
    if action == "disconnect-controller":
        op.require(reply.get("disconnected") is True, "Disconnect failed")
        IDENTITY.unlink()
        publish(
            {
                "connected": False,
                "address": addr,
                "installed": view.get("installed", False),
            }
        )
        return "Directory entry removed. Installed packages and local policies are unchanged."
    op.require(
        re.fullmatch("[0-9a-f]{16}", reply.get("id", "")), "Invalid directory response"
    )
    publish(
        {
            "connected": True,
            "id": reply["id"],
            "seen": int(time.time()),
            "agent": reply.get("agent") is True,
            "installed": view.get("installed", False),
            "address": addr,
        }
    )
    return "Controller registered. Device approval remains local."


if __name__ == "__main__":
    if sys.argv[1:] == ["store"]:
        op.require(os.getuid() != 0, "Unprivileged install required")
        data = sys.stdin.buffer.read(3715073)
        op.require(hashlib.sha256(data).hexdigest() == MSI_HASH, "Invalid MSI")
        TARGET.mkdir(mode=0o700, exist_ok=True)
        op.atomic(TARGET / "windows-x64.msi", data)
        op.atomic(
            TARGET / "windows-x64.json",
            json.dumps(
                {
                    "version": "0.0.33",
                    "size": len(data),
                    "sha256": MSI_HASH,
                    "lab_only": True,
                }
            ).encode(),
        )
        sys.exit(0)
    with (op.STATE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            # A maintenance job owns this cycle. The next timer retries.
            sys.exit(0)
        import standalone
        standalone.refresh()
        import automatic
        if automatic.MODE.exists():
            automatic.update("heartbeat", publish)
        elif IDENTITY.exists() and json.loads(op.read(VIEW, "{}")).get("connected"):
            perform("refresh-registration")
