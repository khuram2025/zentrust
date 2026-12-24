"""Socket-activated appliance jobs. Never take a command, path or URL from a requester."""

import fcntl
import json
import os
import platform
import pwd
import re
import shutil
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operations as op

STATUS = op.ETC / "maintenance.json"
EXPORT = op.ETC / "maintenance.ztbackup"
QUEUE = op.STATE / "rolling.json"


def save(s, state, message):
    s.update(state=state, message=message, time=int(time.time()))
    op.atomic(STATUS, json.dumps(s).encode(), 0o644)


def waiting():
    """Whether the HA coordinator still has to act on a queued change."""
    return any(f.is_file() and json.loads(f.read_bytes())["until"] >= time.time()
               for f in (op.STATE / "routing-request.json", QUEUE))


def receive(product, name, folder, limit):
    client = op.edge()
    cfg = client.config()
    channel = op.read(op.ETC / "channel")
    op.require(
        channel in ("lab", "pilot", "stable")
        and op.read(op.ETC / "feed") == cfg["url"] + "/feed/controller",
        "Feed mismatch",
    )
    with (
        client.request(cfg, f"/feed/{product}/{channel}/{name}", stream=True) as stream,
        (folder / name).open("xb") as f,
    ):
        for chunk in stream.iter_content(65536):
            op.require(f.tell() + len(chunk) <= limit, "Payload too large")
            f.write(chunk)


def installed(pkg):
    return op.output("dpkg-query", "-W", "-f=${Version}", pkg)


def offer(product, folder):
    folder.mkdir()
    try:
        receive(product, "release.json", folder, 8192)
    except RuntimeError as exc:
        if str(exc) == "gateway returned 404":
            return None
        raise
    receive(product, "release.sig", folder, 256)
    meta = folder / "release.json"
    op.require(
        op.ok(
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            op.ETC / "release.pub",
            "-rawin",
            "-in",
            meta,
            "-sigfile",
            folder / "release.sig",
        ),
        "Signature rejected",
    )
    m = json.loads(meta.read_bytes())
    core = product == "controller"
    pkg = "zentrust-controller" if core else m["package"]
    seq = op.STATE / ("sequence" if core else "os-sequence")
    op.require(
        m["product"] == "zentrust-" + product
        and m["channel"] == op.read(op.ETC / "channel")
        and m["arch"] == op.output("dpkg", "--print-architecture")
        and type(m["sequence"]) is int
        and m["sequence"] > 0
        and type(m["expires"]) is int
        and time.time() < m["expires"] <= time.time() + 31 * 86400
        and re.fullmatch("[a-f0-9]{64}", m["sha256"])
        and re.fullmatch("[0-9][A-Za-z0-9.+:~-]{0,90}", m["version"]),
        "Wrong release target",
    )
    upgrade = False
    if core:
        upgrade = op.database_upgrade(m)
        op.require(not (upgrade and m.get("standby_safe") is True), "Wrong release target")
    else:
        dist = platform.freedesktop_os_release()
        op.require(
            pkg in ("wget", "patch", "xxd")
            and dist["ID"] == "ubuntu"
            and dist["VERSION_ID"] == m["ubuntu"],
            "Unsupported OS target",
        )
    old = installed(pkg)
    pending = op.ok("dpkg", "--compare-versions", m["version"], "gt", old)
    if pending:
        op.require(m["sequence"] > int(op.read(seq, "0")), op.CONSUMED if core else "Sequence replay")
    return {
        "package": pkg,
        "installed": old,
        "version": m["version"],
        "available": pending,
        "sha256": m["sha256"],
        "expires": m["expires"],
        "sequence": m["sequence"],
        "standby_safe": m.get("standby_safe") is True,
        "database_upgrade": upgrade,
    }


def system_update(m, folder):
    name = m["package"]
    ver = m["version"]
    deb = folder / "package.deb"
    receive("os", "package.deb", folder, 64 * 1024**2)
    op.require(
        op.digest(deb) == m["sha256"] and shutil.disk_usage("/").free >= 2**30,
        "OS payload rejected",
    )
    for field, value in (
        ("Architecture", op.output("dpkg", "--print-architecture")),
        ("Version", ver),
        ("Package", name),
    ):
        op.require(
            op.output("dpkg-deb", "-f", deb, field) == value, "OS package mismatch"
        )
    op.run("apt-get", "-o", "APT::Update::Error-Mode=any", "update", "-q")
    op.require(
        "SHA256: " + m["sha256"]
        in op.output("apt-cache", "show", name + "=" + ver).splitlines(),
        "Unknown Ubuntu package",
    )
    op.require(
        op.output("dpkg-query", "-W", "-f=${Status}", name) == "install ok installed"
        and installed(name) == m["installed"],
        "OS package changed",
    )
    plan = op.output("apt-get", "-s", "--no-remove", "install", deb)
    op.require(
        re.findall(r"^Inst (\S+)", plan, re.MULTILINE) == [name]
        and not re.search("^Remv ", plan, re.MULTILINE),
        "Unexpected OS changes",
    )
    op.require(time.time() < m["expires"], "Expired during staging")
    op.run("dpkg", "--refuse-downgrade", "-i", deb)
    op.require(
        installed(name) == ver and not op.output("dpkg", "--audit"),
        "Check OS package state",
    )
    op.atomic(op.STATE / "os-sequence", str(m["sequence"]).encode())
    op.require(
        op.ok("systemctl", "is-active", "--quiet", "zentrust-controller"),
        "Check controller",
    )


def perform(req, s, tmp):
    action = req["action"]
    ha = op.replication()
    s["ha"] = ha["role"] != "Standalone"
    if action in ("prepare-managed", "enroll-managed", "start-tunnel", "stop-tunnel", "leave-managed", "static-trial", "static-confirm", "static-cancel"):
        import standalone
        op.require(not s["ha"], "Standalone setup only")
        if action == "static-trial":
            import local_access

            if local_access.pending():
                save(s, "failed", "A local access change is being tested. Confirm or revert it first.")
                return
        message = standalone.perform(action, req.get("profile"))
        if action in ("leave-managed", "enroll-managed"):
            for name in ("core", "os", "checked", "last_core_sequence", "last_os_sequence"):
                s.pop(name, None)
        save(s, "ready", message)
        return
    if action in (
        "register-controller",
        "refresh-registration",
        "disconnect-controller",
        "fetch-agent",
    ):
        import directory

        op.require(
            not s["ha"] and (op.ETC / "directory-enabled").is_file(),
            "Standalone setup only",
        )
        if action == "disconnect-controller" and not (op.STATE / "cloud-mode").exists():
            op.require(not (op.ETC/"connector.json").exists(), "Leave managed services first")
        message = directory.perform(action, req.get("activation"))
        save(s, "ready", message)
        return
    if action in ("install-core", "install-os", "configure-gateway"):
        import local_access

        try:
            trial = local_access.pending()
        except local_access.Invalid as exc:
            save(s, "failed", str(exc))
            return
        if trial:
            save(s, "failed", "A local access change is being tested. Confirm or revert it first.")
            return
    if action == "configure-gateway":
        import gateway

        op.require(not s["ha"], "Standalone setup only")
        try:
            result = gateway.apply(req)
        except (gateway.Invalid, ValueError) as exc:
            save(s, "failed", str(exc) if isinstance(exc, gateway.Invalid) else "Check the IPv4 address and prefix.")
            return
        save(s, "ready", result or "Gateway settings applied. Review route approval and network policies.")
        return
    if action == "configure-routing":
        import route_change

        op.require(
            ha.get("role") == "Primary"
            and ha.get("state") == "streaming"
            and Path("/run/zt-ha-active").exists(),
            "Healthy HA required",
        )
        route_change.enqueue(req)
        save(s, "ready", "Routing change sent to the HA coordinator.")
        return
    if action == "backup":
        b = op.backup(True)
        op.require(b.stat().st_size <= 64 * 1024**2, "Use offline backup")
        op.atomic(EXPORT, b.read_bytes(), 0o640, "zentrust")
        s.update(backup=op.digest(EXPORT), backup_time=int(b.stat().st_mtime))
        save(s, "ready", "Backup verified. Save a copy outside the appliance.")
        return
    if action == "check":
        s["interfaces"] = op.network_status()["interfaces"]
        # Clear stale install buttons even if a subsequent check cannot finish.
        s.pop("core", None)
        s.pop("os", None)
        s.update(
            core=offer("controller", tmp / "controller"), os=offer("os", tmp / "os")
        )
        s["last_os_sequence"] = int(op.read(op.STATE / "os-sequence", "0"))
        s["last_core_sequence"] = int(op.read(op.STATE / "sequence", "0"))
        s["checked"] = int(time.time())
        if QUEUE.exists():
            q = json.loads(QUEUE.read_bytes())
            if (
                q["until"] > time.time()
                and installed("zentrust-controller") != q["version"]
            ):
                save(s, "queued", "Waiting for the external HA coordinator.")
                return
            QUEUE.unlink()
        save(s, "ready", "Release check finished.")
        return
    core = action == "install-core"
    product = "controller" if core else "os"
    m = offer(product, tmp / product)
    op.require(
        m
        and m["available"]
        and req["release"] == m["sha256"]
        and m == s["core" if core else "os"],
        "Offer changed",
    )
    b = op.backup()
    op.require(
        0 <= time.time() - b.stat().st_mtime < 3600
        and op.digest(b) == req["backup"] == s["backup"] == op.digest(EXPORT),
        "Backup mismatch",
    )
    if s["ha"]:
        op.require(
            core
            and m["standby_safe"]
            and ha["role"] == "Primary"
            and ha["state"] == "streaming"
            and Path("/run/zt-ha-active").is_file(),
            "HA needs rolling maintenance",
        )
    if core:
        op.check_management_address()
        op.fetch()
        actual, _ = op.verified()
        op.require(
            actual["sha256"] == m["sha256"]
            and actual["sequence"] == m["sequence"]
            and actual["version"] == m["version"],
            "Stage changed",
        )
        op.atomic(op.STATE / "offhost.sha256", req["backup"].encode())
        if s["ha"]:
            op.require(actual.get("standby_safe") is True, "HA incompatible")
            op.atomic(
                QUEUE,
                json.dumps(
                    dict(
                        **m,
                        backup=req["backup"],
                        until=min(m["expires"], int(time.time()) + 1800),
                    )
                ).encode(),
            )
            save(
                s,
                "queued",
                "Staged and verified. The external HA coordinator must now upgrade the standby.",
            )
            return
        op.apply()
    else:
        system_update(m, tmp / product)
    m.update(available=False, installed=installed(m["package"]))
    s["core" if core else "os"] = m
    op.run("systemctl", "start", "zentrust-health.service")
    s["last_os_sequence"] = int(op.read(op.STATE / "os-sequence", "0"))
    s["last_core_sequence"] = int(op.read(op.STATE / "sequence", "0"))
    save(
        s,
        "complete",
        "Installed " + m["package"] + " " + m["version"] + ". Review system health.",
    )


def main():
    with (
        socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as conn,
        (op.STATE / "lock").open("a") as lock,
    ):
        conn.settimeout(5)
        uid = struct.unpack(
            "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )[1]
        op.require(uid == pwd.getpwnam("zentrust").pw_uid, "Local controller required")
        data = conn.makefile("rb").readline(8193)
        op.require(len(data) <= 8192 and data.endswith(b"\n"), "Invalid request")
        req = json.loads(data)
        op.require(
            req["action"]
            in (
                "check",
                "backup",
                "install-os",
                "install-core",
                "local-access",
                "configure-gateway",
                "configure-routing",
                "register-controller",
                "refresh-registration",
                "disconnect-controller",
                "fetch-agent",
                "prepare-managed", "enroll-managed", "start-tunnel", "stop-tunnel", "leave-managed", "static-trial", "static-confirm", "static-cancel",
            ),
            "Invalid action",
        )
        # A registration heartbeat briefly shares this lock. Stay within the
        # controller's eight second acknowledgement deadline and never queue
        # an install beyond the lifetime of its requesting connection.
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    if req["action"] == "local-access":
                        conn.sendall(b'{"error":"The appliance is busy with other maintenance. Try again shortly."}')
                    return
                time.sleep(0.1)
        if req["action"] == "local-access":
            import local_access

            os.dup2(2, 1)
            local_access.serve(conn, req, "Finish the pending routing change or update first." if waiting() else None)
            return
        s = json.loads(op.read(STATUS, "{}"))
        if (op.STATE / "routing-request.json").is_file() and req["action"] != "check":
            op.require(
                json.loads((op.STATE / "routing-request.json").read_bytes())["until"]
                < time.time(),
                "Routing change pending",
            )
        if QUEUE.is_file() and req["action"] != "check":
            op.require(
                json.loads(QUEUE.read_bytes())["until"] < time.time(),
                "Rolling update pending",
            )
        os.dup2(2, 1)
        save(s, "busy", "Running maintenance. The console may briefly reconnect.")
        try:
            conn.sendall(b"OK\n")
            with tempfile.TemporaryDirectory(dir=op.STATE) as work:
                perform(req, s, Path(work))
        except (Exception, SystemExit) as exc:  # noqa: BLE001
            save(
                s,
                "failed",
                str(exc) if isinstance(exc, SystemExit) and str(exc) in (op.ADDRESS_CHANGED, op.CONSUMED)
                else "Maintenance stopped. Check the release, backup and service journal before retrying.",
            )
            print(
                "Maintenance stopped",
                type(exc).__name__,
                str(exc) if isinstance(exc, SystemExit) else "",
                file=sys.stderr,
            )
            raise SystemExit(1)


if __name__ == "__main__":
    main()
