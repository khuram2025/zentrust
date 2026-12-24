"""Fixed, local maintenance operations for a dedicated ZenTrust appliance."""
from contextlib import contextmanager
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess as sp
import sys
import tempfile
import time

ETC = Path("/etc/zentrust")
STATE = Path("/var/lib/zt-maintenance")
STAGE = STATE / "incoming"
FIREWALL = Path("/etc/nftables.conf")
HERE = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def run(*argv, **kwargs):
    return sp.run(argv, check=True, **kwargs)


def output(*argv):
    return sp.check_output(argv, text=True, stderr=sp.DEVNULL).strip()


def ok(*argv):
    return sp.call(argv, stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0


def atomic(path, data, mode=0o600, group=None):
    """Replace a file in one step. `group` is set before the new file takes the
    name, so a reader in that group never meets a version it cannot open."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        if group:
            os.fchown(f.fileno(), 0, grp.getgrnam(group).gr_gid)
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def read(path, default=""):
    return path.read_text().strip() if path.is_file() else default


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def latest():
    return max(Path("/var/backups/zentrust").glob("zentrust-*.ztbackup"),
               default=None, key=lambda f: f.stat().st_mtime)


def last_backup(before, newest):
    """How the latest run of the backup service ended, or None if that is not known.

    systemd forgets a unit's past when the machine restarts, and that of a
    unit no timer needs as soon as it ends. So what the report before this
    one said (`before`) stands until a newer run ends, and a failure until
    there is a newer file (`newest`).
    """
    if not isinstance(before, dict) or type(before.get("at")) is not int or type(before.get("ok")) is not bool:
        before = None
    try:
        unit = dict(line.split("=", 1) for line in output(
            "systemctl", "show", "zentrust-backup.service", "--timestamp=unix",
            "-p", "LoadState,ActiveState,Result,InactiveEnterTimestamp").splitlines())
        if unit["LoadState"] != "loaded" or unit["ActiveState"] not in ("inactive", "failed"):
            return before
        if before and not before["ok"] and before["at"] < (newest or 0) <= time.time() + 300:
            before = {"at": newest, "ok": True, "result": "success"}
        ended = int(unit["InactiveEnterTimestamp"].removeprefix("@") or 0)
    except (OSError, sp.CalledProcessError, ValueError, KeyError):
        return before
    # The same run as before: clearing a failed unit does not make it succeed
    if not ended or before and before["at"] >= ended:
        return before
    return {"at": ended, "ok": unit["Result"] == "success", "result": unit["Result"][:40]}


def backups(ha, before):
    """What is known of the daily backup. A value that could not be read is None."""
    key = ETC/"backup.passphrase"
    try:
        path = latest()
        newest = int(path.stat().st_mtime) if path else 0
    except OSError:
        newest = None
    return {
        # a standby holds a copy of the primary's database and saves nothing
        "expected": ha["role"] != "Standby",
        "configured": key.is_file(),
        "since": int(key.stat().st_mtime) if key.is_file() else None,
        "timer": ok("systemctl", "is-active", "--quiet", "zentrust-backup.timer"),
        "newest": newest,
        "last": last_backup(before, newest),
    }


GIB = 2**30


def volumes():
    """Free space of each volume ZenTrust writes to, once each, with the free
    bytes below which it is low and critical. An update needs 1 GiB."""
    rows, seen = [], set()
    for name, path in (("system", "/"), ("database", "/var/lib/postgresql"),
                       ("backup", "/var/backups/zentrust")):
        try:
            device = os.stat(path).st_dev
            if device in seen:
                continue
            use = shutil.disk_usage(path)
        except OSError:
            continue
        seen.add(device)
        critical = max(GIB, min(use.total // 20, 3*GIB))
        rows.append(dict(name=name, free=use.free, total=use.total, critical=critical,
                         low=max(critical*3//2, min(use.total*15 // 100, 10*GIB))))
    return rows


def replication():
    if not (ETC/"ha-address").is_file():
        return {"role": "Standalone"}
    sql = """
    SELECT CASE WHEN pg_is_in_recovery() THEN 'Standby' ELSE 'Primary' END,
      CASE WHEN pg_is_in_recovery() THEN
        (SELECT status FROM pg_stat_wal_receiver LIMIT 1)
      ELSE (SELECT state FROM pg_stat_replication WHERE application_name='ztstandby' LIMIT 1) END,
      CASE WHEN pg_is_in_recovery() THEN pg_wal_lsn_diff(pg_last_wal_receive_lsn(),pg_last_wal_replay_lsn())
      ELSE (SELECT pg_wal_lsn_diff(pg_current_wal_lsn(),replay_lsn) FROM pg_stat_replication
        WHERE application_name='ztstandby' LIMIT 1) END;
    """
    try:
        role, state, lag = output("setpriv", "--reuid=postgres", "--regid=postgres", "--clear-groups",
                                  "psql", "-XAt", "-d", "postgres", "-c", sql).split("|")
        return dict(role=role, state=state or "disconnected", lag=int(lag) if lag else None)
    except (OSError, sp.CalledProcessError, ValueError):
        return {"role": "Unknown", "state": "unavailable"}


def network_status():
    service = read(ETC/"ha-address").split()
    roles = {"ztha": "HA replication", "ztmgmt": "Management",
             "ztwest": "Transit", "zteast": "Transit"}
    if service:
        roles[service[0]] = "Service"
    enabled = (ETC/"routing.json").exists()
    active = Path("/run/netns/zt-routing").exists()
    result = {"configured": enabled, "active": active, "peers": [], "routes": [], "interfaces": []}
    links = json.loads(output("ip", "-j", "addr", "show"))
    if active:
        links.extend(json.loads(output("ip", "-n", "zt-routing", "-j", "addr", "show")))
    for row in links[:18]:
        name = row["ifname"]
        if name != "lo":
            result["interfaces"].append({
                "name": name,
                "role": roles.get(name, "Additional" if service else "Standalone"),
                "up": "LOWER_UP" in row["flags"],
                "mtu": row["mtu"],
                "addresses": [a["local"]+"/"+str(a["prefixlen"]) for a in row["addr_info"]
                              if a["family"] == "inet"][:4],
            })
    result["interfaces"].sort(key=lambda n: n["name"])
    if not enabled:
        return result
    ports = json.loads((ETC/"routing.json").read_bytes())["ports"]
    def protocols(*args):
        return output("birdc", "-s", "/run/zt-routing/control/bird.ctl", "show", *args)
    states = protocols("protocols").splitlines() if active else []
    neighbors = protocols("ospf", "neighbors").splitlines() if active and any(
        v["mode"] == "ospf" for v in ports.values()) else []
    for name, port in ports.items():
        proto = port["mode"]
        state = next((s.split()[-1] for s in states if s.split()[:1] == [name]), "Waiting")
        if proto == "ospf":
            state = "Full" if any(name in s.split() and "Full/" in s for s in neighbors) else "Waiting"
        if proto != "static":
            result["peers"].append({"interface": name, "address": port["peer"], "protocol": proto.upper(),
                                    "state": state if active else "Inactive"})
    if active:
        rows = json.loads(output("ip", "-n", "zt-routing", "-j", "-4", "route", "show"))
        for route in rows[:40]:
            dev = route.get("dev")
            if dev not in ports:
                continue
            port = ports[dev]
            net = str(ipaddress.IPv4Network(route["dst"]))
            source = "Connected" if route["protocol"] == "kernel" else (
                "Static" if net in port["static"] else port["mode"].upper())
            result["routes"].append({"prefix": net, "gateway": route.get("gateway", ""),
                                     "interface": dev, "protocol": source})
    return result


def health():
    boot = next(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*"), None)
    backup = latest()
    now = int(time.time())
    saved = int(backup.stat().st_mtime) if backup else 0
    try:
        before = json.loads(read(ETC/"health.json", "{}"))["backups"]["last"]
    except (OSError, ValueError, KeyError, TypeError):
        before = None
    active = lambda unit: ok("systemctl", "is-active", "--quiet", unit)
    packages = output("dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n")
    try:
        updates = output("apt-get", "-s", "upgrade").count("\nInst ")
    except sp.CalledProcessError:
        updates = -1
    fw = output("nft", "list", "chain", "inet", "zentrust_host", "input") if active("nftables") and ok("nft", "list", "chain", "inet", "zentrust_host", "input") else ""
    ssh = output("sshd", "-T") if ok("sshd", "-T") else ""
    disk = output("findmnt", "-no", "SOURCE", "/")
    ha = replication()
    tpm = Path("/dev/tpmrm0").is_char_device()
    checks = {
        "UEFI Secure Boot": bool(boot and boot.read_bytes()[4:] == b"\1"),
        "Encrypted root volume": "crypt" in output("lsblk", "-nso", "TYPE", disk).split(),
        "Controller service": active("zentrust-controller"),
        "PostgreSQL socket": ok("pg_isready", "-h", "/var/run/postgresql"),
        "Default-deny input firewall": "policy drop" in fw,
        "SSH defaults to keys and denies root": all(x in ssh.splitlines() for x in
            ("passwordauthentication no", "permitrootlogin no", "authenticationmethods publickey")),
        "Controller AppArmor profile": "zt-controller (enforce)" in read(Path("/sys/kernel/security/apparmor/profiles")),
        "Linux audit service": active("auditd"),
        "Security update timer": active("apt-daily-upgrade.timer"),
        "Clock synchronized": output("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
        "Daily backup timer": active("zentrust-backup.timer"),
        "Backup within 26 hours": 0 <= now - saved <= 93600,
    }
    saves = backups(ha, before)
    if saves["expected"] and saves["last"]:
        checks["Last backup run"] = saves["last"]["ok"]
    disks = volumes()
    if disks:
        checks["Free storage"] = all(d["free"] >= d["low"] for d in disks)
    uptime = read(Path("/proc/uptime"))
    if (ETC/"require-tpm").exists():
        checks["Required TPM resource manager"] = tpm
    if ha["role"] != "Standalone":
        checks["PostgreSQL replication streaming"] = ha.get("state") == "streaming"
        if ha["role"] == "Standby":
            checks["Standby controller fenced"] = not checks.pop("Controller service") and not Path("/run/zt-ha-active").exists()
            checks.pop("Backup within 26 hours")
        else:
            checks["Active role granted"] = Path("/run/zt-ha-active").is_file()
    try:
        net = network_status()
        if net["configured"]:
            writer = ha["role"] == "Primary" and Path("/run/zt-ha-active").exists()
            checks["Routing follows HA role"] = net["active"] == writer
            if writer:
                checks["Routing adjacencies"] = all(
                    peer["state"] in ("Full", "Established") for peer in net["peers"])
            checks["Host forwarding disabled"] = read(Path("/proc/sys/net/ipv4/ip_forward")) == "0"
    except (OSError, sp.CalledProcessError, ValueError, TypeError, KeyError, IndexError):
        net = {"error": True}
        checks["Network telemetry"] = False
    report = dict(schema=1, network=net, time=now, os=platform.freedesktop_os_release()["PRETTY_NAME"],
                  ha=ha, tpm=tpm,
                  kernel=platform.release(), version=output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller"),
                  release=read(STATE/"release", "base image"), channel=read(ETC/"channel", "offline"),
                  available=updates, packages=sum(x.startswith("ii") for x in packages.splitlines()),
                  free=shutil.disk_usage("/").free, reboot=Path("/run/reboot-required").exists(),
                  backup=saved, checks=checks, backups=saves, volumes=disks,
                  boot=now - int(float(uptime.split()[0])) if uptime else None)
    atomic(ETC/"health.json", json.dumps(report, indent=2).encode(), 0o644)
    lines = [f"{report['os']}   |   {report['version']}   |   {report['channel']}",
             time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now))]
    lines.append(f"{ha['role']}   {ha.get('state','')}   |   TPM {'present' if tpm else 'absent'}")
    lines.extend(("  OK     " if result else "  REVIEW ") + label for label, result in checks.items())
    Path("/run/zt-health").mkdir(exist_ok=True)
    atomic(Path("/run/zt-health/status"), ("\n".join(lines)+"\n").encode(), 0o644)


def inventory():
    rows = output("dpkg-query", "-W", "-f=${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\n")
    components = []
    for line in rows.splitlines():
        status, name, arch, version = line.split("\t")
        if status.startswith("ii"):
            components.append(dict(type="library", name=name, version=version,
                                   purl=f"pkg:deb/ubuntu/{name}@{version}?arch={arch}"))
    atomic(STATE/"packages.cdx.json", json.dumps(dict(bomFormat="CycloneDX", specVersion="1.5",
           version=1, components=components), indent=2).encode())
    for filename, command in [("units", ["systemctl", "list-unit-files", "--no-pager"]),
                              ("sockets", ["ss", "-lntu"])]:
        atomic(STATE/filename, output(*command).encode())
    print(len(components), "packages recorded in", STATE)


def backup(create=False):
    if create:
        run("systemctl", "start", "zentrust-backup.service")
    path = latest()
    require(path and not path.is_symlink(), "Missing encrypted backup")
    with (ETC/"backup.passphrase").open("rb") as key:
        run("runuser", "-u", "zentrust", "--", "zt-controller", "inspect-backup",
            path, "--passphrase-file", "-", stdin=key, stdout=sp.DEVNULL)
    print("Verified encrypted backup", path.name, digest(path))
    return path


def schema():
    return int(output("runuser", "-u", "postgres", "--", "psql", "-XAt", "-d", "zentrust",
                      "-c", "SELECT max(version) FROM _sqlx_migrations WHERE success"))


def database_upgrade(m):
    """Whether installing this release upgrades the database.

    A release names the database version it ends on ("schema"). One that
    changes the database also names the one version it starts from
    ("schema_from"). Anything else is refused, so a package can neither be
    installed on a database it was not built for nor migrate unannounced.
    """
    now = schema()
    require(type(m.get("schema")) is int, "Schema mismatch")
    if m["schema"] == now:
        return False
    require(type(m.get("schema_from")) is int and m["schema_from"] == now < m["schema"],
            "Schema mismatch")
    return True


def verified(stage=None):
    stage = stage or STAGE
    meta = stage/"release.json"
    require(all(p.is_file() for p in (meta, stage/"release.sig", stage/"controller.deb",
                                     ETC/"release.pub")), "Stage a signed package and configure release trust first")
    require(meta.stat().st_size <= 8192, "Invalid release metadata")
    require(ok("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", ETC/"release.pub",
               "-rawin", "-in", meta, "-sigfile", stage/"release.sig"), "Invalid release signature")
    m = json.loads(meta.read_bytes())
    channel = read(ETC/"channel")
    require(channel in ("lab", "pilot", "stable") and m["channel"] == channel, "Channel mismatch")
    require(m["expires"] > time.time(), "Expired release")
    require(type(m["sequence"]) is int and m["sequence"] > int(read(STATE/"sequence", "0")), "Replay blocked")
    database_upgrade(m)
    require(type(m["expires"]) is int and m["expires"] <= time.time()+31*86400, "Invalid lifetime")
    deb = stage/"controller.deb"
    require(digest(deb) == m["sha256"], "Payload digest mismatch")
    arch = output("dpkg", "--print-architecture")
    if (ETC/"connector.json").is_file():
        require(m.get("product") == "zentrust-controller" and m.get("arch") == arch,
                "Wrong release target")
    for field, value in [("Architecture", arch), ("Package", "zentrust-controller"), ("Version", m["version"])]:
        require(output("dpkg-deb", "-f", deb, field) == value, "Unexpected package " + field)
    old = output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller")
    require(ok("dpkg", "--compare-versions", m["version"], "gt", old), "Downgrade blocked")
    require(ok("apt-get", "-s", "--no-remove", "install", deb), "Package dependencies unsatisfied")
    require(shutil.disk_usage("/").free >= max(2**30, 5*deb.stat().st_size), "Insufficient free space")
    print("Verified", channel, m["version"], "sequence", m["sequence"])
    return m, deb


def edge():
    import importlib.util
    spec = importlib.util.spec_from_file_location("zt_connector", HERE/"connector.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def report(event):
    if not (ETC/"connector.json").is_file():
        return
    if (ETC/"ha-address").is_file() and not Path("/run/zt-ha-active").exists():
        run("logger", "-t", "zt-maintenance", "--", "Standby release", event)
        return
    try:
        client = edge()
        client.request(client.config(), "/report", {"event": event, "version": client.version()})
    except Exception:
        print("Gateway report unavailable", file=sys.stderr)


def fetch():
    import urllib.parse
    base = read(ETC/"feed")
    channel = read(ETC/"channel")
    url = urllib.parse.urlsplit(base)
    require(url.scheme == "https" and url.hostname and not url.username and not url.query and
            not url.fragment and channel in ("lab", "pilot", "stable"), "Invalid HTTPS feed")
    STAGE.mkdir(mode=0o700, exist_ok=True)
    connected = (ETC/"connector.json").is_file()
    if connected:
        client = edge()
        cfg = client.config()
        require(base == cfg["url"] + "/feed/controller", "Unexpected release origin")
    with tempfile.TemporaryDirectory(dir=STATE) as work:
        for name, limit in [("release.json", 8192), ("release.sig", 256), ("controller.deb", 536870912)]:
            if connected:
                with client.request(cfg, "/feed/controller/"+channel+"/"+name, stream=True) as res:
                    with (Path(work)/name).open("xb") as f:
                        for chunk in res.iter_content(65536):
                            require(f.tell()+len(chunk) <= limit, "Oversized release")
                            f.write(chunk)
                continue
            run("curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
                "--max-time", "300", "--max-filesize", str(limit), "--output", Path(work)/name,
                base.rstrip("/")+"/"+channel+"/"+name)
        verified(Path(work))
        for name in ("controller.deb", "release.sig", "release.json"):
            os.replace(Path(work)/name, STAGE/name)
    report("planned")


def restart():
    run("systemctl", "restart", "zentrust-controller")
    for _ in range(30):
        if ok("curl", "-kfSs", "--max-time", "2", "https://127.0.0.1:9443/api/oidc/info") and ok(
                "pg_isready", "-h", "/var/run/postgresql"):
            audit()
            return
        time.sleep(1)
    raise SystemExit("Controller health gate failed")


def audit():
    run("runuser", "-u", "zentrust", "--", "env", "ZT_DATABASE_URL=postgres:///zentrust?host=/var/run/postgresql",
        "zt-controller", "verify-audit")


def passive():
    return ((ETC/"ha-address").is_file() and not Path("/run/zt-ha-active").exists()
            and not ok("systemctl", "is-active", "zentrust-controller")
            and replication().get("role") == "Standby"
            and replication().get("state") == "streaming")


def installed_health(standby):
    if standby:
        require(passive(), "Standby lost replication or fencing")
    else:
        restart()


@contextmanager
def package_lock():
    """Act as dpkg's frontend before reserving a release sequence.

    Use the same POSIX locks as apt. A running unattended update must leave
    the retry counter and rollback cache untouched. Never unlink lock files.
    """
    with open("/var/lib/dpkg/lock-frontend", "a") as frontend:
        try:
            fcntl.lockf(frontend, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Check for a standalone dpkg already running. dpkg itself takes
            # this inner lock again for each installation.
            with open("/var/lib/dpkg/lock", "a") as inner:
                fcntl.lockf(inner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            raise SystemExit("Ubuntu package manager busy. Wait for it to finish and retry.") from None
        yield


def rollback(*, frontend_locked=False):
    old = STATE/"previous.deb"
    standby = passive()
    require(standby or not (ETC/"ha-address").exists() or Path("/run/zt-ha-active").exists(),
            "Uncertain HA role")
    require(digest(old) == read(STATE/"previous.sha256"), "Previous package damaged")
    require(schema() == int(read(STATE/"previous.schema")), "Changed schema needs supervised database recovery")
    if frontend_locked:
        run("dpkg", "-i", old, env=dict(os.environ, DPKG_FRONTEND_LOCKED="true"))
    else:
        run("dpkg", "-i", old)
    installed_health(standby)
    shutil.copyfile(old, STATE/"current.deb")
    atomic(STATE/"release", b"rolled back")
    report("rolled-back")


def access():
    # This file runs isolated (python3 -I), without its folder on the path.
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import local_access
    return local_access


def no_trial():
    try:
        trial = access().pending()
    except access().Invalid as exc:
        raise SystemExit(str(exc)) from None
    require(not trial, "A local access change is being tested. Confirm or revert it in the console, or wait 90 seconds")


ADDRESS_CHANGED = ("The management IPv4 address no longer matches setup. Restore its DHCP "
                   "reservation or correct management addressing before installing. No update was started.")
CONSUMED = ("This update was already attempted and the installed version is older. "
            "Check the rollback log and request a newer signed recovery release. Do not reset the counter.")


def check_management_address():
    """A configured gateway cannot restart if its source IP has disappeared."""
    cfg = STATE/"gateway.json"
    if (ETC/"ha-address").exists() or not (ETC/"standalone").exists() or not cfg.exists():
        return
    ports = json.loads(cfg.read_bytes())["ports"]
    if not ports:
        return
    addr = read(ETC/"directory-enabled")
    rows = json.loads(output("ip", "-j", "-4", "addr", "show", "up"))
    candidates = [row["ifname"] for row in rows if row["ifname"] != "lo"
                  and any(a.get("family") == "inet" and a.get("scope") == "global"
                          and a.get("local") == addr for a in row.get("addr_info", []))]
    require(len(candidates) == 1 and candidates[0] not in {p["name"] for p in ports}, ADDRESS_CHANGED)


def apply():
    no_trial()
    check_management_address()
    m, deb = verified()
    old = STATE/"current.deb"
    require(output("dpkg-deb", "-f", old, "Version") == output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller"),
            "Cache the installed package first")
    b = backup()
    require(0 <= time.time()-b.stat().st_mtime < 3600 and digest(b) == read(STATE/"offhost.sha256"),
            "Verify a fresh off-host backup and record its SHA-256 before applying")
    before = schema()
    standby = passive()
    if (ETC/"ha-address").is_file():
        # A standby's database is a read-only copy, so it cannot be upgraded in place.
        require(m["schema"] == before, "A database upgrade on an HA pair needs a supervised procedure")
        require(standby and m.get("standby_safe") is True, "Upgrade the fenced, streaming standby first")
    if not standby:
        require(ok("systemctl", "is-active", "zentrust-controller"), "Controller must be healthy before upgrade")
        audit()
    with package_lock():
        check_management_address()
        _install(m, deb, old, before, standby)


def _install(m, deb, old, before, standby):
    shutil.copyfile(old, STATE/"previous.deb")
    atomic(STATE/"previous.sha256", digest(old).encode())
    # The version the previous package runs on. Rollback refuses once the
    # database has moved past it.
    atomic(STATE/"previous.schema", str(before).encode())
    atomic(STATE/"sequence", str(m["sequence"]).encode())
    try:
        run("dpkg", "-i", deb, env=dict(os.environ, DPKG_FRONTEND_LOCKED="true"))
        installed_health(standby)
        require(output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller") == m["version"],
                "Installed version mismatch")
        require(schema() == m["schema"], "Unexpected migration")
    except (SystemExit, sp.CalledProcessError):
        report("failed")
        rollback(frontend_locked=True)
        raise
    shutil.copyfile(deb, old)
    atomic(STATE/"release", f"release {m['sequence']}".encode())
    report("applied")


def network(op):
    # Save the complete known-good firewall before a trial. Persist only
    # after reconnecting. A reboot also recovers the old policy.
    trial = STATE/"trial.nft"
    unit = "zt-network-revert"
    if op == "network stage":
        import re
        no_trial()
        cidr = ipaddress.IPv4Network(input("Management network (CIDR) > "))
        require(cidr.prefixlen > 0, "Unrestricted management is prohibited")
        new = FIREWALL.read_text()
        if access().START in new:
            # The console manages these rules: open the console and SSH for this network
            # as well, on every interface, and leave the other rules as they are.
            try:
                new = access().admit(new, str(cidr))
            except access().Invalid as exc:
                raise SystemExit(str(exc)) from None
        else:
            new, count = re.subn(r"(?m)^define MGMT_NET = .*", "define MGMT_NET = "+str(cidr), new)
            require(count == 1, "Unexpected firewall")
        require(not ok("systemctl", "is-active", "--quiet", unit+".timer"), "Trial already active")
        atomic(trial, new.encode())
        run("nft", "-c", "-f", trial)
        run("systemd-run", "--unit="+unit, "--on-active=90s", "--timer-property=AccuracySec=1s",
            "/usr/sbin/nft", "-f", FIREWALL)
        run("nft", "-f", trial)
        print("Reconnect and run zt network confirm within 90 seconds")
    else:
        require(ok("systemctl", "is-active", "--quiet", unit+".timer"), "Trial expired")
        run("nft", "-c", "-f", trial)
        atomic(FIREWALL, trial.read_bytes())
        run("systemctl", "stop", unit+".timer")
        run("nft", "-f", FIREWALL)
        trial.unlink()


def setup():
    require(not (ETC/"controller.env").exists(), "Already provisioned")
    print("ZenTrust Appliance  |  Initial configuration")
    addr = str(ipaddress.IPv4Address(input("Device API IPv4 address > ")))
    mgmt = ipaddress.IPv4Network(input("Management network (CIDR) > "))
    require(mgmt.prefixlen > 0, "Unrestricted management is prohibited")
    overlay = ipaddress.IPv4Network(input("Mesh CIDR [100.64.0.0/10] > ") or "100.64.0.0/10")
    require(not overlay.overlaps(mgmt) and ipaddress.IPv4Address(addr) not in overlay and
            8 <= overlay.prefixlen <= 29, "Choose a separate mesh network with usable addresses")
    owner = input("First owner > ").strip()
    require(owner and input("Apply firewall and provision this host? Type APPLY > ") == "APPLY", "Cancelled")
    run(HERE.parent/"install.sh", "--name", addr, "--public-ip", addr, "--mgmt-net", str(mgmt),
        "--overlay-net", str(overlay), "--owner", owner, "--console-mfa", "on")
    inventory()
    health()


def acquire_maintenance_lock(lock):
    """Wait out a short heartbeat, never retry an operation already started."""
    deadline = time.monotonic() + 5
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise SystemExit("Appliance maintenance is busy. Try again shortly.") from None
            time.sleep(0.1)


if __name__ == "__main__":
    require(os.geteuid() == 0, "Maintenance privileges required")
    op = sys.argv[1]
    if op == "health":
        health()
        sys.exit(0)
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE/"lock").open("a") as lock:
        acquire_maintenance_lock(lock)
        run("logger", "-t", "zt-maintenance", "--", op)
        {"backup create": lambda: backup(True), "backup verify": backup, "inventory": inventory,
         "setup": setup, "audit verify": audit, "update fetch": fetch, "update plan": verified, "update apply": apply,
         "update rollback": rollback, "network stage": lambda: network(op),
         "network confirm": lambda: network(op)}[op]()
