"""Build an appliance cohort pointer for a protected, immutable release directory.

An operator supplies separately trusted public keys. The release signer signs the
metadata and a second approver signs the exact promotion request. Deployment is
explicit. This tool does not sign, upload, start installs or lift emergency holds.
"""

import argparse
import hashlib
import json
import re
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

STAGES = {"lab": (100,), "pilot": (100,), "stable": (5, 25, 100)}


def require(condition):
    if not condition:
        raise ValueError("Promotion requirements not met")


def promote(root, request, approval, release_key, approval_key, now):
    for key in (release_key, approval_key):
        require(isinstance(key, Ed25519PublicKey))
    require(release_key.public_bytes_raw() != approval_key.public_bytes_raw())
    approval_key.verify(approval, request)
    decision = json.loads(request)
    channel = decision["channel"]
    version = decision["version"]
    require(
        channel in STAGES and re.fullmatch("[A-Za-z0-9][0-9A-Za-z._+~-]{0,63}", version)
    )
    require(
        decision["product"] in ("zentrust-controller", "zentrust-os")
        and now - 3600 <= decision["time"] <= now
    )
    require(
        decision["integrity_ok"] is True
        and decision["access_ok"] is True
        and decision["recovered"] is True
        and 0 <= decision["failure_rate"] <= 0.01
    )
    system = decision["product"] == "zentrust-os"
    target = "os" if system else "controller"
    payload = "package.deb" if system else "controller.deb"
    folder = root / target / channel / version
    require(folder.resolve().is_relative_to(root.resolve()) and not folder.is_symlink())
    for name in ("release.json", "release.sig", payload):
        require((folder / name).is_file() and not (folder / name).is_symlink())
    metadata = (folder / "release.json").read_bytes()
    release_key.verify((folder / "release.sig").read_bytes(), metadata)
    require(hashlib.sha256(metadata).hexdigest() == decision["manifest_sha256"])
    record = json.loads(metadata)
    require(
        record["channel"] == channel
        and record["version"] == version
        and record["product"] == decision["product"]
    )
    require(
        record["arch"] == decision["arch"] and record["schema"] == decision["schema"]
    )
    require(
        now < record["expires"] <= now + 31 * 86400
        and type(record["sequence"]) is int
        and record["sequence"] > 0
    )
    if system:
        require(
            record["package"] in ("wget", "patch", "xxd")
            and record["package"] == decision["package"]
            and record["ubuntu"] == decision["ubuntu"] == "26.04"
            and record["arch"] == "amd64"
            and record.get("standby_safe") is False
        )
    with (folder / payload).open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == record["sha256"])
    pointer = root / "rollout.json"
    existing = pointer.read_bytes() if pointer.exists() else b"{}"
    require(hashlib.sha256(existing).hexdigest() == decision["previous_sha256"])
    policy = json.loads(existing)
    lanes = policy.setdefault(target, {})
    stage = decision["percent"]
    stages = STAGES[channel]
    require(type(stage) is int and stage in stages)
    users = decision["eligible"]
    require(isinstance(users, list) and users and len(set(users)) == len(users))
    require(all(re.fullmatch("[a-zA-Z0-9_-]{1,64}", u) for u in users))
    ranked = sorted(
        users, key=lambda u: hashlib.sha256((version + "\n" + u).encode()).digest()
    )
    last = lanes.get(channel)
    if last:
        require(not last["paused"] and "sequence" in last)
        if last["version"] == version:
            require(
                last["manifest"] == decision["manifest_sha256"]
                and last["eligible"] == ranked
            )
            require(stages.index(last["percent"]) + 1 == stages.index(stage))
            require(now - last["at"] >= 86400)
        else:
            require(stage == stages[0] and record["sequence"] > last["sequence"])
    else:
        require(stage == stages[0])
    if channel != "lab":
        previous = lanes["lab" if channel == "pilot" else "pilot"]
        require(
            not previous["paused"]
            and previous["version"] == version
            and previous["payload"] == record["sha256"]
        )
        require(now - previous["at"] >= 86400 and previous["until"] > now)
    lanes[channel] = {
        "version": version,
        "sequence": record["sequence"],
        "manifest": decision["manifest_sha256"],
        "percent": stage,
        "cohort": ranked[: (len(users) * stage + 99) // 100],
        "eligible": ranked,
        "paused": False,
        "at": now,
        "until": record["expires"],
        "payload": record["sha256"],
        "approval": hashlib.sha256(request).hexdigest(),
    }
    return policy


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("root", "request", "approval", "signer", "approver", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    result = promote(
        args.root,
        args.request.read_bytes(),
        args.approval.read_bytes(),
        load_pem_public_key(args.signer.read_bytes()),
        load_pem_public_key(args.approver.read_bytes()),
        int(time.time()),
    )
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True)
