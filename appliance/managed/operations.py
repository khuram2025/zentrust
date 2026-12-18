"""Fixed, local maintenance operations for a dedicated ZenTrust appliance."""
import fcntl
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


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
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


def health():
    boot = next(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*"), None)
    backup = latest()
    now = int(time.time())
    saved = int(backup.stat().st_mtime) if backup else 0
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
        "SSH restricted to keys": all(x in ssh.splitlines() for x in
            ("passwordauthentication no", "permitrootlogin no", "authenticationmethods publickey")),
        "Controller AppArmor profile": "zt-controller (enforce)" in read(Path("/sys/kernel/security/apparmor/profiles")),
        "Linux audit service": active("auditd"),
        "Security update timer": active("apt-daily-upgrade.timer"),
        "Clock synchronized": output("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
        "Daily backup timer": active("zentrust-backup.timer"),
        "Backup within 26 hours": 0 <= now - saved <= 93600,
    }
    if (ETC/"require-tpm").exists():
        checks["Required TPM resource manager"] = tpm
    if ha["role"] != "Standalone":
        checks["PostgreSQL replication streaming"] = ha.get("state") == "streaming"
        if ha["role"] == "Standby":
            checks["Standby controller fenced"] = not checks.pop("Controller service") and not Path("/run/zt-ha-active").exists()
            checks.pop("Backup within 26 hours")
        else:
            checks["Active role granted"] = Path("/run/zt-ha-active").is_file()
    report = dict(schema=1, time=now, os=platform.freedesktop_os_release()["PRETTY_NAME"],
                  ha=ha, tpm=tpm,
                  kernel=platform.release(), version=output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller"),
                  release=read(STATE/"release", "base image"), channel=read(ETC/"channel", "offline"),
                  available=updates, packages=sum(x.startswith("ii") for x in packages.splitlines()),
                  free=shutil.disk_usage("/").free, reboot=Path("/run/reboot-required").exists(),
                  backup=saved, checks=checks)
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


def verified():
    meta = STAGE/"release.json"
    require(all(p.is_file() for p in (meta, STAGE/"release.sig", STAGE/"controller.deb",
                                     ETC/"release.pub")), "Stage a signed package and configure release trust first")
    require(meta.stat().st_size <= 8192, "Invalid release metadata")
    require(ok("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", ETC/"release.pub",
               "-rawin", "-in", meta, "-sigfile", STAGE/"release.sig"), "Invalid release signature")
    m = json.loads(meta.read_bytes())
    channel = read(ETC/"channel")
    require(channel in ("lab", "pilot", "stable") and m["channel"] == channel, "Channel mismatch")
    require(m["expires"] > time.time(), "Expired release")
    require(type(m["sequence"]) is int and m["sequence"] > int(read(STATE/"sequence", "0")), "Replay blocked")
    require(m["schema"] == schema(), "Schema mismatch")
    require(type(m["expires"]) is int and m["expires"] <= time.time()+31*86400, "Invalid lifetime")
    deb = STAGE/"controller.deb"
    require(digest(deb) == m["sha256"], "Payload digest mismatch")
    arch = output("dpkg", "--print-architecture")
    for field, value in [("Architecture", arch), ("Package", "zentrust-controller"), ("Version", m["version"])]:
        require(output("dpkg-deb", "-f", deb, field) == value, "Unexpected package " + field)
    old = output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller")
    require(ok("dpkg", "--compare-versions", m["version"], "gt", old), "Downgrade blocked")
    require(ok("apt-get", "-s", "--no-remove", "install", deb), "Package dependencies unsatisfied")
    require(shutil.disk_usage("/").free >= max(2**30, 5*deb.stat().st_size), "Insufficient free space")
    print("Verified", channel, m["version"], "sequence", m["sequence"])
    return m, deb


def fetch():
    import urllib.parse
    base = read(ETC/"feed")
    channel = read(ETC/"channel")
    url = urllib.parse.urlsplit(base)
    require(url.scheme == "https" and url.hostname and not url.username and not url.query and
            not url.fragment and channel in ("lab", "pilot", "stable"), "Invalid HTTPS feed")
    STAGE.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=STATE) as work:
        for name, limit in [("release.json", 8192), ("release.sig", 256), ("controller.deb", 536870912)]:
            run("curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
                "--max-time", "300", "--max-filesize", str(limit), "--output", Path(work)/name,
                base.rstrip("/")+"/"+channel+"/"+name)
        for name in ("controller.deb", "release.sig", "release.json"):
            os.replace(Path(work)/name, STAGE/name)
    verified()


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


def rollback():
    old = STATE/"previous.deb"
    require(digest(old) == read(STATE/"previous.sha256"), "Previous package damaged")
    require(schema() == int(read(STATE/"previous.schema")), "Changed schema needs supervised database recovery")
    run("dpkg", "-i", old)
    restart()
    shutil.copyfile(old, STATE/"current.deb")
    atomic(STATE/"release", b"rolled back")


def apply():
    m, deb = verified()
    old = STATE/"current.deb"
    require(output("dpkg-deb", "-f", old, "Version") == output("dpkg-query", "-W", "-f=${Version}", "zentrust-controller"),
            "Cache the installed package first")
    b = backup()
    require(0 <= time.time()-b.stat().st_mtime < 3600 and digest(b) == read(STATE/"offhost.sha256"),
            "Verify a fresh off-host backup and record its SHA-256 before applying")
    require(ok("systemctl", "is-active", "zentrust-controller"), "Controller must be healthy before upgrade")
    audit()
    shutil.copyfile(old, STATE/"previous.deb")
    atomic(STATE/"previous.sha256", digest(old).encode())
    atomic(STATE/"previous.schema", str(m["schema"]).encode())
    atomic(STATE/"sequence", str(m["sequence"]).encode())
    try:
        run("dpkg", "-i", deb)
        restart()
        require(schema() == m["schema"], "Unexpected migration")
    except (SystemExit, sp.CalledProcessError):
        rollback()
        raise
    shutil.copyfile(deb, old)
    atomic(STATE/"release", f"release {m['sequence']}".encode())


def network(op):
    # Save the complete known-good firewall before a trial. Persist only
    # after reconnecting. A reboot also recovers the old policy.
    trial = STATE/"trial.nft"
    unit = "zt-network-revert"
    if op == "network stage":
        import re
        cidr = ipaddress.IPv4Network(input("Management network (CIDR) > "))
        require(cidr.prefixlen > 0, "Unrestricted management is prohibited")
        new, count = re.subn(r"(?m)^define MGMT_NET = .*", "define MGMT_NET = "+str(cidr), FIREWALL.read_text())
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


if __name__ == "__main__":
    require(os.geteuid() == 0, "Maintenance privileges required")
    op = sys.argv[1]
    if op == "health":
        health()
        sys.exit(0)
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run("logger", "-t", "zt-maintenance", "--", op)
        {"backup create": lambda: backup(True), "backup verify": backup, "inventory": inventory,
         "setup": setup, "audit verify": audit, "update fetch": fetch, "update plan": verified, "update apply": apply,
         "update rollback": rollback, "network stage": lambda: network(op),
         "network confirm": lambda: network(op)}[op]()
