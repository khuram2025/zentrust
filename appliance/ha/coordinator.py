"""External two-member coordinator. The caller owns the exclusive witness lock.

The site adapter provides pinned SSH sessions, PostgreSQL probes, trusted VM
inventory, power fencing, service checks and promotion with a second fence.
Keep site credentials and hypervisor configuration outside the appliance.
"""

import json
import re
import time
from contextlib import ExitStack, closing
from dataclasses import dataclass

ROUTE = "sudo python3 -IB /usr/share/zentrust/appliance/managed/route_change.py "


@dataclass(frozen=True)
class Evidence:
    primary: str
    position: str
    observed: float
    monotonic: float

    def current(self):
        return (
            0 <= time.time() - self.observed < 25
            and 0 <= time.monotonic() - self.monotonic < 25
        )


def transaction(run, pair, data):
    req = json.dumps(data).encode()
    try:
        hashes = [run(s, ROUTE + "prepare", req).strip() for s in pair]
        if (
            len(hashes) != 2
            or hashes[0] != hashes[1]
            or not re.fullmatch(b"[a-f0-9]{64}", hashes[0])
        ):
            raise ValueError("Unmatched routing plans")
        for s in pair:
            run(s, ROUTE + "commit", hashes[0])
        for s in pair:
            if json.loads(run(s, ROUTE + "describe"))["revision"].encode() != hashes[0]:
                raise ValueError("Commit mismatch")
    except Exception:  # noqa: BLE001 - adapters may raise transport-specific errors
        errors = []
        for s in reversed(pair):
            try:
                run(s, ROUTE + "rollback")
            except Exception as e:  # noqa: BLE001 - always attempt the other member
                errors.append(e)
        # A neighbor can remain in backoff after the previous config is restored.
        # Confirm the old intent on both nodes before finalizing the rejection.
        if errors:
            for s in pair:
                if (
                    json.loads(run(s, ROUTE + "describe"))["revision"]
                    != data["release"]
                ):
                    raise RuntimeError("Manual rollback review required") from errors[0]
        result = "rejected"
    else:
        result = "applied"
    for s in pair:
        run(s, ROUTE + result)
    return result


class Coordinator:
    def __init__(self, backend, emit):
        self.host = backend
        self.emit = emit
        self.proof = None

    def pause(self):
        self.proof = None

    def poll(self):
        h = self.host
        machines = h.vmlist()
        alive = [r for r in ("a", "b") if h.vm(r) in machines]
        if len(alive) != 2:
            proof = self.proof
            if (
                proof
                and alive == [h.peer(proof.primary)]
                and proof.current()
                and h.fenced(proof.primary)
                and proof.current()
            ):
                self.pause()
                self.emit("confirmed power fence " + proof.primary)
                h.promote(alive[0], proof.position)
                self.emit("promoted " + alive[0])
            else:
                if not alive or not proof or not proof.current():
                    self.pause()
                self.emit("degraded or no current fence")
            return
        with ExitStack() as stack:
            guests = {r: stack.enter_context(closing(h.connect(r))) for r in alive}
            prim = [
                r
                for r, s in guests.items()
                if h.qry(s, "select pg_is_in_recovery()") == "f"
            ]
            if len(prim) != 1:
                self.pause()
                self.emit("role conflict")
                return
            r = prim[0]
            a, b = guests[r], guests[h.peer(r)]
            for s in [a, b]:
                if (
                    h.run(
                        s,
                        "sudo test -e /var/lib/zt-maintenance/rolling.json && echo queued || echo clear",
                    ).strip()
                    != b"clear"
                ):
                    self.pause()
                    self.emit("upgrade in progress")
                    return
            if (
                h.run(
                    b,
                    "sudo test ! -e /run/zt-ha-active && (systemctl is-active zentrust-controller || true)",
                ).strip()
                != b"inactive"
            ):
                self.pause()
                self.emit("standby not fenced")
                return
            if (
                h.run(
                    a,
                    "sudo test -e /run/zt-ha-active && systemctl is-active zentrust-controller",
                ).strip()
                != b"active"
                or not h.respond()
            ):
                self.emit("service unavailable")
                return
            lsn = h.sync(a, b, quiet=True)
            stamp = Evidence(r, lsn, time.time(), time.monotonic())
            x, y = [json.loads(h.run(s, ROUTE + "poll")) for s in (a, b)]
            if x["revision"] != y["revision"] or y["request"]:
                self.pause()
                self.emit("configuration conflict")
                return
            if x["request"]:
                self.pause()
                self.emit("routing " + transaction(h.run, [b, a], x["request"]))
                return
            self.proof = stamp
            self.emit("armed " + r)
