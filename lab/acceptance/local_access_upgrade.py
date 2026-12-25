"""Local access on an upgraded appliance: real packages, controller, services and firewall.

Runs inside lab/acceptance/box.sh, never on a real host:

    box.sh run python3 local_access_upgrade.py upgrade OLD.deb NEW.deb
    box.sh reboot
    box.sh run python3 local_access_upgrade.py after-restart

The box needs PostgreSQL's programs; PG_ROOT names a folder with them if they are not
installed. AFTER_INSTALL is a command to run after NEW.deb, to test files not packaged yet.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time

if not Path("/etc/systemd/system/box.target").exists() or b"container=unshare" not in Path("/proc/1/environ").read_bytes():
    raise SystemExit("Run this inside lab/acceptance/box.sh")

HOST, ADMIN, OTHER = "10.20.0.1", "10.20.0.10", "10.20.0.11"
SAVED = Path("/root/upgrade.json")
FIREWALL = Path("/etc/nftables.conf")
PAGE = "/api/v1/appliance/local-access"


def sh(*argv, **kw):
    done = sp.run(argv, text=True, capture_output=True, **kw)
    if done.returncode:
        raise SystemExit(f"{argv[0]} {argv[1:3]} failed: {(done.stdout + done.stderr)[-1500:]}")
    return done.stdout.strip()


def step(text):
    print("ok  ", text, flush=True)


def wait(what, check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.3)
    raise SystemExit("never happened: " + what)


def network():
    sh("ip", "netns", "add", "client")
    sh("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "eth0", "netns", "client")
    sh("ip", "addr", "add", HOST + "/24", "dev", "lan0")
    sh("ip", "link", "set", "lan0", "up")
    for a in (ADMIN, OTHER):
        sh("ip", "-n", "client", "addr", "add", a + "/24", "dev", "eth0")
    sh("ip", "-n", "client", "link", "set", "eth0", "up")


def curl(*argv, source=ADMIN, limit="4"):
    return sp.run(["ip", "netns", "exec", "client", "curl", "-ksS", "-m", limit, "--interface", source, *argv],
                  text=True, capture_output=True)


def reaches(source, port=9443):
    """Whether the firewall lets the connection through; also true when nothing listens."""
    return curl("-o", "/dev/null", f"https://{HOST}:{port}/", source=source, limit="1").returncode != 28


def console():
    return curl("-o", "/dev/null", f"https://{HOST}:9443/", limit="1").returncode == 0


class Console:
    """The owner's browser: HTTP/2, one session."""

    def __init__(self, password):
        self.jar = "/root/jar"
        Path(self.jar).unlink(missing_ok=True)
        status, _ = self.ask("POST", "/api/login", dict(username="admin", password=password))
        assert status == 200, status

    def args(self, method, path, body=None):
        out = ["-X", method, "-b", self.jar, "-c", self.jar, "-H", "x-zentrust: 1", "-H", "content-type: application/json",
               "-w", "\n%{http_code} %{http_version} %{num_connects}\n", f"https://{HOST}:9443{path}"]
        return out + (["-d", json.dumps(body)] if body is not None else [])

    def ask(self, method, path, body=None):
        out = curl(*self.args(method, path, body), limit="15")
        assert out.returncode == 0, out.stderr
        text, last = out.stdout.rstrip("\n").rsplit("\n", 1)
        assert last.split()[1] == "2", last
        return int(last.split()[0]), json.loads(text) if text else None

    def view(self):
        status, view = self.ask("GET", PAGE)
        assert status == 200, (status, view)
        return view

    def change(self, action, revision, rules=None, want=200):
        body = dict(action=action, revision=revision)
        if rules is not None:
            body["rules"] = rules
        status, view = self.ask("POST", PAGE, body)
        assert status == want, (status, view)
        return view

    def one_connection(self, *requests):
        """Sends the requests the way a browser does, on one connection while the server
        keeps it open. Returns for each the answer and whether it needed a new connection."""
        argv = []
        for r in requests:
            argv += (["--next", "-ksS", "-m", "15", "--interface", ADMIN] if argv else []) + self.args(*r)
        lines = [s for s in curl(*argv, limit="15").stdout.splitlines() if s]
        return [(json.loads(lines[i]), lines[i + 1].split()[2] != "0") for i in range(0, len(lines), 2)]


def database():
    root = os.environ.get("PG_ROOT", "")
    programs = next(Path(root + "/usr/lib/postgresql").glob("*/bin"))
    library = f"LD_LIBRARY_PATH={root}/usr/lib/x86_64-linux-gnu"
    if sp.call(["getent", "passwd", "postgres"], stdout=sp.DEVNULL):
        sh("useradd", "--system", "--home", "/var/lib/postgresql", "--create-home", "postgres")
    sh("install", "-d", "-o", "postgres", "/var/lib/pgt")
    pg = lambda *a: sh("runuser", "-u", "postgres", "--", "env", library, "LC_ALL=C.UTF-8", str(programs / a[0]), *a[1:])
    pg("initdb", "-D", "/var/lib/pgt", "-A", "trust")
    Path("/etc/systemd/system/postgresql.service").write_text(
        "[Service]\nType=notify\nUser=postgres\nRuntimeDirectory=postgresql\nRuntimeDirectoryMode=0755\n"
        f"Environment={library} LC_ALL=C.UTF-8\nExecStart={programs}/postgres -D /var/lib/pgt "
        "-c listen_addresses= -k /run/postgresql\n[Install]\nWantedBy=box.target\n")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "postgresql")
    pg("createuser", "-h", "/run/postgresql", "zentrust")
    pg("createdb", "-h", "/run/postgresql", "-O", "zentrust", "zentrust")
    # what the package's backup before an upgrade calls
    for tool in ("pg_dump", "psql"):
        Path("/usr/local/bin", tool).write_text(f'#!/bin/sh\n{library} exec {programs}/{tool} "$@"\n')
        Path("/usr/local/bin", tool).chmod(0o755)


def version():
    return sh("dpkg-query", "-W", "-f=${Version}", "zentrust-controller")


def upgrade(old, new):
    network()
    sh("dpkg", "--force-depends", "-i", old)
    was = version()
    database()
    # as the setup of that version leaves it: one management network for SSH and the console
    share = Path("/usr/share/zentrust/appliance")
    text = (share / "nftables/zentrust-appliance.nft").read_text().replace("192.0.2.0/24", "10.20.0.0/24")
    assert "10.20.0.0/24" in text
    FIREWALL.write_text(text)
    env = (share / "controller.env").read_text().replace("zentrust.example.internal", HOST).replace("192.0.2.10", HOST)
    Path("/etc/zentrust/controller.env").write_text(env)
    Path("/etc/zentrust/directory-enabled").write_text(HOST)
    Path("/var/lib/zt-maintenance").mkdir(mode=0o700, exist_ok=True)
    sh("systemctl", "enable", "--now", "nftables")
    for unit in ("zentrust-controller.service", "zt-maintenance.socket"):  # the box starts box.target
        link = Path("/etc/systemd/system/box.target.wants", unit)
        link.parent.mkdir(exist_ok=True)
        link.symlink_to("/usr/lib/systemd/system/" + unit)
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", "zentrust-controller", "zt-maintenance.socket")
    password = secrets.token_urlsafe(18)
    ztc = ["runuser", "-u", "zentrust", "--", "env", "ZT_DATABASE_URL=postgres:///zentrust?host=/var/run/postgresql", "zt-controller"]
    wait("the old console", console)
    sh(*ztc, "create-user", "--username", "admin", "--role", "owner", input=password + "\n")
    sh(*ztc, "set-console-mfa", "off")
    Console(password)
    assert reaches(OTHER) and reaches(ADMIN, 8443)
    step(f"{was} runs, with the firewall its setup wrote")

    sh("dpkg", "--force-depends", "-i", new)
    if hook := os.environ.get("AFTER_INSTALL"):
        sh("sh", "-c", hook)
    wait("the new console", console)
    assert FIREWALL.read_text() == text, "the upgrade changed the firewall file"
    me = Console(password)
    view = me.view()
    everyone = dict(source="0.0.0.0/0", port="", https=False, ssh=False, ping=True, enabled=True)
    setup = dict(source="10.20.0.0/24", port="", https=True, ssh=True, ping=False, enabled=True)
    assert view["rules"] == [setup, everyone] and view["problem"] is None and not view["pending"], view
    assert (view["source"], view["via"], view["ssh"]) == (ADMIN, "lan0", True), view
    step(f"{version()} shows the same rules, and the upgrade left the file alone")

    # who may ask
    out = curl("-o", "/dev/null", "-w", "%{http_code}", f"https://{HOST}:9443{PAGE}")
    assert out.stdout == "401", out
    me.change("stage", view["revision"], [dict(setup, source="10.99.0.0/16")], want=409)
    me.change("stage", "0" * 64, [setup], want=409)
    me.change("stage", view["revision"], [dict(setup, source="nonsense")], want=409)
    assert FIREWALL.read_text() == text
    step("no session, no console rule left, an old page and a bad address are refused")

    # a browser keeps its connection, so the controller has to end it
    mine = dict(setup, source=ADMIN + "/32", ssh=False)
    stage = ("POST", PAGE, dict(action="stage", revision=view["revision"], rules=[mine]))
    answers = me.one_connection(("GET", PAGE), stage, *[("GET", PAGE)] * 6)
    before, tested, *polls = answers
    assert before[1] and not tested[1] and tested[0]["pending"] and not tested[0]["fresh"], answers
    # the page asks until it is on a new connection; the old one must not count
    assert sum(new for _, new in polls) == 1 and polls[-1][0]["fresh"], [(v["fresh"], new) for v, new in polls]
    assert all(v["fresh"] == any(n for _, n in polls[:i + 1]) for i, (v, _) in enumerate(polls))
    assert not reaches(OTHER) and reaches(ADMIN) and reaches(OTHER, 8443)
    me.change("revert", tested[0]["revision"])
    assert reaches(OTHER) and FIREWALL.read_text() == text
    step("the test began, the browser had to connect again, and reverting put everything back")

    # confirmed
    view = me.change("stage", view["revision"], [mine, everyone])
    view = me.change("confirm", view["revision"])
    assert not view["pending"] and view["last"]["result"] == "confirmed" and view["rules"] == [mine, everyone], view
    assert not reaches(OTHER) and reaches(ADMIN) and reaches(OTHER, 8443)
    step("confirmed rules are saved, and devices still connect")

    # nobody confirms: the timer alone, with the controller and the service gone
    kept = FIREWALL.read_text()
    view = me.change("stage", view["revision"], [mine, dict(setup, source=OTHER + "/32")])
    assert reaches(OTHER)
    sh("systemctl", "stop", "zentrust-controller", "zt-maintenance.socket")
    time.sleep(91)
    assert FIREWALL.read_text() == kept
    sh("systemctl", "start", "zentrust-controller", "zt-maintenance.socket")
    wait("the console after the test", console)
    view = me.view()
    assert not reaches(OTHER) and view["last"]["result"] == "expired" and view["rules"] == [mine, everyone], view
    step("an unconfirmed test ended after 90 seconds without the controller")

    events = [e["action"] for e in me.ask("GET", "/api/audit?limit=50")[1] if e["action"].startswith("appliance.access.")]
    for name in ("request", "refused", "testing", "reverted", "confirmed"):
        assert "appliance.access." + name in events, (name, events)
    step("the audit log has each request and result")

    # left running for the restart
    me.change("stage", view["revision"], [mine, dict(setup, source=OTHER + "/32")])
    assert reaches(OTHER)
    SAVED.write_text(json.dumps(dict(password=password, kept=kept, rules=[mine, everyone])))
    SAVED.chmod(0o600)
    print("PASS, now restart the box and run after-restart", flush=True)


def after_restart():
    saved = json.loads(SAVED.read_text())
    network()
    wait("the console", console)
    assert FIREWALL.read_text() == saved["kept"] and not reaches(OTHER) and reaches(OTHER, 8443)
    view = Console(saved["password"]).view()
    assert view["rules"] == saved["rules"] and not view["pending"] and view["last"]["result"] == "expired" and view["problem"] is None, view
    print("PASS after a restart during a test: the confirmed rules are in use", flush=True)


if __name__ == "__main__":
    {"upgrade": upgrade, "after-restart": after_restart}[sys.argv[1]](*sys.argv[2:])
