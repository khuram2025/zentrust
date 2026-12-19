"""Two-node configuration transaction. Only the external witness can commit."""

import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operations as op
import routing as rt

DISPLAY = op.ETC / "routing-state.json"
QUEUE = op.STATE / "routing-request.json"
STAGED = op.STATE / "routing-next.json"
PREVIOUS = op.STATE / "routing-before.json"
GRANT = Path("/run/zt-ha-active")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def public(cfg):
    return {
        **cfg,
        "ports": {
            name: {k: v for k, v in p.items() if k != "mac"}
            for name, p in cfg["ports"].items()
        },
    }


def revision(cfg):
    return hashlib.sha256(encode(public(cfg))).hexdigest()


def snapshot(result=None, watch=False):
    cfg = rt.check()
    old = json.loads(op.read(DISPLAY, "{}"))
    data = {
        "config": public(cfg),
        "revision": revision(cfg),
        "watch": int(time.time()) if watch else old.get("watch", 0),
        "result": result or old.get("result", "ready"),
        "pending": QUEUE.exists(),
    }
    if data != old:
        op.atomic(DISPLAY, encode(data), 0o640)
    import grp

    os.chown(DISPLAY, 0, grp.getgrnam("zentrust").gr_gid)
    return data


def candidate(request):
    current = rt.check()
    rt.require(revision(current) == request["release"], "Configuration changed")
    cfg = request["routing"]
    for name in rt.PORTS:
        port = cfg["ports"][name]
        rt.require("mac" not in port, "Hardware assignment is fixed")
        port["mac"] = current["ports"][name]["mac"]
        for k in ("learn", "static"):
            rt.require(
                all(
                    isinstance(n, str) and "/" in n and str(rt.NETWORK(n)) == n
                    for n in port[k]
                ),
                "Use canonical IPv4 CIDRs",
            )
    protected = rt.networks()
    protected.append(
        rt.ipaddress.IPv4Interface(
            (op.ETC / "ha-address").read_text().split()[1]
        ).network
    )
    rt.validate(cfg, protected)
    rt.require(revision(cfg) != revision(current), "No change")
    bird, nft = rt.rules(cfg)
    with tempfile.TemporaryDirectory(dir=op.STATE) as work:
        path = Path(work) / "preview.conf"
        op.atomic(path, bird.encode())
        rt.run("bird", "-p", "-c", path)
        rt.run("nft", "-c", "-f", "-", data=nft)
    return cfg


def enqueue(req):
    rt.require(
        time.time() - json.loads(DISPLAY.read_bytes()).get("watch", 0) < 35,
        "Witness offline",
    )
    cfg = candidate(req)
    op.atomic(
        QUEUE,
        encode(
            {
                "release": req["release"],
                "routing": public(cfg),
                "until": int(time.time()) + 120,
            }
        ),
    )
    snapshot("pending")


def prepare(obj):
    rt.require(0 < obj["until"] - time.time() <= 125, "Expired request")
    rt.require(not (op.STATE / "rolling.json").exists(), "Controller update queued")
    rt.require(op.replication().get("state") == "streaming", "Replication required")
    cfg = candidate(obj)
    op.atomic(PREVIOUS, rt.CONFIG.read_bytes())
    op.atomic(STAGED, encode(cfg))
    print(revision(cfg))


def activate(blob):
    before = json.loads(rt.CONFIG.read_bytes())
    after = json.loads(blob)
    op.atomic(rt.CONFIG, blob)
    if not GRANT.exists():
        rt.require(op.passive(), "Lost standby fencing")
        return
    rt.require(op.replication()["role"] == "Primary", "Lost primary role")
    if before["ports"] == after["ports"]:
        # Atomically replace only this namespace's transit table.
        _, nft = rt.rules(after)
        rt.ns("nft", "-f", "-", data="delete table inet zt_transit\n" + nft)
    else:
        rt.run("systemctl", "restart", "zt-routing")
        for _ in range(28):
            time.sleep(1)
            try:
                state = op.network_status()
                if (
                    state["active"]
                    and all(
                        p["state"] in ("Full", "Established") for p in state["peers"]
                    )
                    and all(
                        n["up"] for n in state["interfaces"] if n["role"] == "Transit"
                    )
                ):
                    return
            except (OSError, op.sp.CalledProcessError):
                continue
        raise RuntimeError("Routing did not converge")


def command(action):
    if action == "poll":
        current = snapshot(watch=True)
        print(
            json.dumps(
                {
                    "revision": current["revision"],
                    "request": json.loads(QUEUE.read_bytes())
                    if QUEUE.exists()
                    else None,
                }
            )
        )
        return
    if action == "describe":
        print(json.dumps(snapshot()))
        return
    with (op.STATE / "lock").open("a") as lock:
        op.fcntl.flock(lock, op.fcntl.LOCK_EX | op.fcntl.LOCK_NB)
        if action == "prepare":
            prepare(json.load(sys.stdin))
        elif action == "commit":
            rt.require(
                rt.CONFIG.read_bytes() == PREVIOUS.read_bytes(), "Stale transaction"
            )
            rt.require(
                revision(json.loads(STAGED.read_bytes())) == sys.stdin.read().strip(),
                "Digest mismatch",
            )
            activate(STAGED.read_bytes())
        elif action == "rollback":
            if (
                STAGED.exists()
                and PREVIOUS.exists()
                and rt.CONFIG.read_bytes() == STAGED.read_bytes()
            ):
                activate(PREVIOUS.read_bytes())
        elif action in ("applied", "rejected"):
            QUEUE.unlink(missing_ok=True)
            STAGED.unlink(missing_ok=True)
            snapshot(action, watch=True)
            rt.run("systemctl", "--no-block", "start", "zentrust-health.service")
        else:
            raise ValueError("Unknown operation")


if __name__ == "__main__":
    command(sys.argv[1])
