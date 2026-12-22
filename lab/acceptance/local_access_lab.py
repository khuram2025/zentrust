"""Local access against a real nftables and systemd: run inside lab/acceptance/box.sh, never on a real host.

It flushes the firewall it finds. Two client namespaces stand for two interfaces, and
plain TCP and UDP listeners stand for the console, SSH and the device ports.
"""
from concurrent.futures import ThreadPoolExecutor
import importlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import threading
import time

ROOT = Path(sys.argv[1])          # a checkout, or /usr/share/zentrust for an installed package
FULL = "--full" in sys.argv       # also wait out one real 90-second test
STEP = os.environ.get("LAB_STEP")
if not Path("/etc/systemd/system/box.target").exists() or Path("/proc/1/environ").read_bytes().find(b"container=unshare") < 0:
    raise SystemExit("Run this inside lab/acceptance/box.sh")
sys.path.insert(0, str(ROOT / "appliance/managed"))
la = importlib.import_module("local_access")
op = la.op
op.STATE.mkdir(parents=True, exist_ok=True)

LANS = {"lan0": ("10.20.0.1", ["10.20.0.10", "10.20.0.11"]), "lan1": ("192.168.60.1", ["192.168.60.10"])}
ADMIN, OTHER, SECOND = "10.20.0.10", "10.20.0.11", "192.168.60.10"
WHERE = {a: n for n, (_, clients) in LANS.items() for a in clients}
la.interfaces = lambda: [dict(name=n, up=True, addresses=[a + "/24"]) for n, (a, _) in LANS.items()]
template = (ROOT / "appliance/nftables/zentrust-appliance.nft").read_text()


def sh(*argv, **kw):
    return sp.run(argv, check=True, text=True, capture_output=True, **kw).stdout


def network():
    for n, (host, clients) in LANS.items():
        if sp.call(["ip", "link", "show", n], stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0:
            return
        sh("ip", "netns", "add", "c-" + n)
        sh("ip", "link", "add", n, "type", "veth", "peer", "name", "eth0", "netns", "c-" + n)
        sh("ip", "addr", "add", host + "/24", "dev", n)
        sh("ip", "link", "set", n, "up")
        for c in clients:
            sh("ip", "-n", "c-" + n, "addr", "add", c + "/24", "dev", "eth0")
        sh("ip", "-n", "c-" + n, "link", "set", "eth0", "up")
        sh("ip", "-n", "c-" + n, "route", "add", "default", "via", host)


def serve():
    def tcp(port):
        s = socket.create_server(("0.0.0.0", port))
        while True:
            c, _ = s.accept()
            threading.Thread(target=echo, args=(c,), daemon=True).start()

    def echo(c):
        while data := c.recv(100):
            c.sendall(data)

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 3478))
        while True:
            data, peer = s.recvfrom(100)
            s.sendto(data, peer)

    sp.call(["systemctl", "stop", "ssh.socket", "ssh.service"], stderr=sp.DEVNULL)
    for port in (22, 8443, 9443, 5000):  # 443 is redirected to 8443
        threading.Thread(target=tcp, args=(port,), daemon=True).start()
    threading.Thread(target=udp, daemon=True).start()
    time.sleep(0.2)


PROBE = """
import socket, sys
kind, source, host, port = sys.argv[1:]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1); s.bind((source, 0)); s.connect((host, int(port))); s.sendall(b"x"); sys.exit(s.recv(1) != b"x")
"""


def reach(source, what):
    n = WHERE[source]
    host = LANS[n][0]
    ns = ["ip", "netns", "exec", "c-" + n]
    if what == "ping":
        argv = ["ping", "-c1", "-W1", "-I", source, host]
    else:
        kind, port = {"https": ("tcp", 9443), "ssh": ("tcp", 22), "device": ("tcp", 8443), "device443": ("tcp", 443),
                      "stun": ("udp", 3478), "closed": ("tcp", 5000)}[what]
        argv = [sys.executable, "-c", PROBE, kind, source, host, str(port)]
    return sp.call(ns + argv, stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0


def matrix():
    asked = [(s, w) for s in WHERE for w in ("https", "ssh", "ping", "device", "device443", "stun", "closed")]
    with ThreadPoolExecutor(len(asked)) as pool:
        got = [q for q, ok in zip(asked, pool.map(lambda q: reach(*q), asked)) if ok]
    return {s: [w for source, w in got if source == s] for s in WHERE}


ALWAYS = ["device", "device443", "stun"]


def expect(**want):
    got = matrix()
    for source, services in ((ADMIN, want["admin"]), (OTHER, want["other"]), (SECOND, want["second"])):
        assert got[source] == services + ALWAYS, (source, got[source], services)


def ask(do, source=ADMIN, age=0.0, **more):
    return la.handle(dict(operation=do, source=source, age=age * 1000, sent=time.time() * 1000, **more))


def refused(text, *args, **kw):
    try:
        ask(*args, **kw)
    except la.Invalid as exc:
        assert text in str(exc), (text, str(exc))
        return
    raise AssertionError("not refused: " + text)


def rule(source, port="", https=False, ssh=False, ping=False, enabled=True):
    return dict(source=source, port=port, https=https, ssh=ssh, ping=ping, enabled=enabled)


def reset(text):
    la.STATE.unlink(missing_ok=True)
    (op.STATE / "local-access.json").unlink(missing_ok=True)
    op.FIREWALL.write_text(text)
    op.FIREWALL.chmod(0o755)
    sh("nft", "-f", str(op.FIREWALL))


def setup_file(first="10.20.0.0/24", web=None, ssh=True, base=template):
    """What install.sh and zt-setup write."""
    text = la.re.sub(r"(?m)^define MGMT_NET = .*", "define MGMT_NET = " + first, base)
    if web:
        text = text.replace("ip saddr $MGMT_NET tcp dport 9443 accept", "ip saddr { " + ", ".join(web) + " } tcp dport 9443 accept")
    if not ssh:
        text = "\n".join(s for s in text.splitlines() if "tcp dport 22 " not in s) + "\n"
    return text


def step(name):
    print("ok  ", name, flush=True)


def after_restart():
    """Second half of the restart check: the box was killed during a test."""
    want = json.loads(Path("/root/before.json").read_text())
    sh("nft", "-f", str(op.FIREWALL)) if not sp.getoutput("nft list tables") else None
    assert la.digest(op.FIREWALL.read_text()) == want["file"]
    view = ask("read")
    assert not view["pending"] and view["last"]["result"] == "expired" and view["problem"] is None, view
    expect(**want["reach"])
    step("a restart during a test loads the saved rules and says the test expired")


def main():
    network()
    serve()
    if STEP == "after-restart":
        return after_restart()
    whole = op.FIREWALL
    la.SECONDS = 30

    # every file setup can have written keeps meaning the same once it is managed
    old = Path("/root/first.nft").read_text() if Path("/root/first.nft").exists() else template
    variants = [
        ("one network", setup_file(), dict(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"]), True),
        ("two console networks", setup_file(web=["10.20.0.0/24", "192.168.60.0/24"]),
         dict(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["https", "ping"]), True),
        ("SSH off at setup", setup_file(ssh=False), dict(admin=["https", "ping"], other=["https", "ping"], second=["ping"]), False),
        ("one computer", setup_file(first=ADMIN + "/32"), dict(admin=["https", "ssh", "ping"], other=["ping"], second=["ping"]), True),
        ("the first release's file", setup_file(base=old), dict(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"]), True),
    ]
    for name, text, want, ssh in variants:
        reset(text)
        if "zentrust_devices_443" in text:
            expect(**want)
        view = ask("read")
        assert view["problem"] is None and view["ssh"] is ssh and not view["pending"], view
        rows = view["rules"] + [rule("10.99.0.0/16", ping=True)]
        view = ask("stage", revision=view["revision"], rules=rows)
        assert view["pending"] and view["mine"] and view["remaining"] > 20 and view["rules"] == rows, view
        view = ask("confirm", revision=view["revision"])
        assert not view["pending"] and view["rules"] == rows and view["last"]["result"] == "confirmed" and view["problem"] is None, view
        if "zentrust_devices_443" in text:
            expect(**want)
        assert whole.stat().st_mode & 0o777 == 0o755
        sh("nft", "-f", str(whole))
        assert ask("read")["problem"] is None
        step("taken over unchanged: " + name)

    # one interface, one service at a time, and off means off
    reset(setup_file())
    before = ask("read")
    rows = [rule(ADMIN + "/32", "lan0", https=True, ping=True), rule("192.168.60.0/24", "lan1", ssh=True),
            rule(OTHER, "lan0", https=True, enabled=False), rule("192.168.60.0/24", "lan0", https=True)]
    text = whole.read_text()
    view = ask("stage", revision=before["revision"], rules=rows)
    assert view["rules"][2]["source"] == OTHER + "/32"
    expect(admin=["https", "ping"], other=[], second=["ssh"])
    assert whole.read_text() == text, "the file changed before confirmation"
    step("rules apply per interface, source and service; disabled rules do not; device ports are unaffected")

    # what may not happen during a test
    rev = view["revision"]
    refused("Another change", "stage", revision=before["revision"], rules=rows)
    refused("earlier connection", "confirm", age=60, revision=rev)
    refused("computer that started", "confirm", source=SECOND, revision=rev)
    refused("already ended", "confirm", revision="0" * 64)
    assert ask("read", age=60)["fresh"] is False and ask("read")["fresh"] is True
    assert ask("read", source=SECOND)["fresh"] is False
    for command in ("network stage", "update apply"):
        out = sp.run([sys.executable, "-I", str(ROOT / "appliance/managed/operations.py"), command], input="10.0.0.0/8\n",
                     text=True, capture_output=True)
        assert out.returncode and "being tested" in out.stderr, out
    step("a second change, an old connection, another computer and the command line are refused")

    ask("revert", revision=rev)
    assert whole.read_text() == text
    expect(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"])
    refused("already ended", "confirm", revision=rev)
    assert not sp.getoutput("systemctl list-timers --all --no-legend 'zt-access-*'")
    step("revert restores the saved rules at once and stops the timer")

    # SSH can come back after every SSH rule was off and the file was loaded again
    view = ask("stage", revision=ask("read")["revision"], rules=[rule("10.20.0.0/24", https=True)])
    view = ask("confirm", revision=view["revision"])
    sh("nft", "-f", str(whole))
    assert view["ssh"] is True and ask("read")["problem"] is None
    view = ask("stage", revision=view["revision"], rules=[rule("10.20.0.0/24", https=True, ssh=True)])
    expect(admin=["https", "ssh"], other=["https", "ssh"], second=[])
    view = ask("confirm", revision=view["revision"])
    sh("nft", "-f", str(whole))
    expect(admin=["https", "ssh"], other=["https", "ssh"], second=[])
    assert ask("read")["problem"] is None
    step("SSH comes back with its rate limit after all SSH rules were off")
    reset(text)

    # an open connection survives, so only a new one proves access
    s = sp.Popen(["ip", "netns", "exec", "c-lan0", sys.executable, "-c",
                  "import socket,sys\ns=socket.create_connection(('10.20.0.1',9443),2,('%s',0))\nfor line in sys.stdin:\n s.sendall(b'x'); print(s.recv(1)==b'x',flush=True)" % OTHER],
                 stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    def alive():
        s.stdin.write("\n"); s.stdin.flush()
        return s.stdout.readline().strip() == "True"
    assert alive()
    la.SECONDS = 6
    view = ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
    expect(admin=["https"], other=[], second=[])
    assert alive(), "an established connection was cut"
    time.sleep(6.5)
    assert alive()
    expect(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"])
    refused("already ended", "confirm", revision=view["revision"])
    view = ask("read")
    assert view["last"]["result"] == "expired" and not view["pending"] and whole.read_text() == text, view
    s.kill()
    step("the timer alone restores the saved rules; open connections are never cut")

    # no decision in the last seconds, where the timer could overtake it
    view = ask("stage", revision=view["revision"], rules=[rule(ADMIN, https=True)])
    time.sleep(1.5)
    refused("ending", "confirm", revision=view["revision"])
    time.sleep(5)
    assert ask("read")["last"]["result"] == "expired"
    step("a confirmation in the last five seconds is refused")

    # interrupted at every point of a confirmation, and by the timer itself
    la.SECONDS = 30
    real = la.finish
    for point in ("file written", "timer ran first"):
        reset(text)
        view = ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
        def died(*_):
            raise KeyboardInterrupt
        la.finish = died
        try:
            ask("confirm", revision=view["revision"])
        except KeyboardInterrupt:
            pass
        la.finish = real
        p = json.loads(la.STATE.read_text())
        if point == "timer ran first":
            sh("systemctl", "start", "--wait", p["unit"] + ".service")
        else:
            assert ask("read")["pending"]  # still running, and the timer now keeps the confirmed rules
            sh("systemctl", "start", "--wait", p["unit"] + ".service")
        sh("systemctl", "stop", p["unit"] + ".timer")
        view = ask("read")
        assert view["last"]["result"] == "confirmed" and view["problem"] is None and view["rules"] == [rule(ADMIN + "/32", https=True)], view
        expect(admin=["https"], other=[], second=[])
        step("confirmed rules win when interrupted: " + point)

    # a file replaced and a rollback that raced it, before the rollback file was replaced
    reset(text)
    view = ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
    p = json.loads(la.STATE.read_text())
    whole.write_bytes(la.CANDIDATE.read_bytes())
    sh("systemctl", "start", "--wait", p["unit"] + ".service")
    expect(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"])
    sh("systemctl", "stop", p["unit"] + ".timer")
    assert ask("read")["last"]["result"] == "confirmed"
    expect(admin=["https"], other=[], second=[])
    step("a rollback that overtakes a confirmation is corrected")

    # a failed change leaves nothing behind
    reset(text)
    run = op.run
    def broken(*argv, **kw):
        if argv[:2] == ("nft", "-f") and argv[2] == la.TRIAL:
            raise sp.CalledProcessError(1, argv)
        return run(*argv, **kw)
    op.run = broken
    try:
        ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
        raise AssertionError("applied")
    except sp.CalledProcessError:
        pass
    op.run = run
    view = ask("read")
    assert view["last"]["result"] == "failed" and not view["pending"] and view["problem"] is None
    assert not sp.getoutput("systemctl list-timers --all --no-legend 'zt-access-*'")
    step("a change that cannot be applied leaves the saved rules and no timer")

    # drift
    sh("nft", "insert", "rule", "inet", "zentrust_host", "input", "tcp", "dport", "9999", "accept")
    view = ask("read")
    assert "differs" in view["problem"], view
    refused("differs", "stage", revision=view["revision"], rules=[rule(ADMIN, https=True)])
    sh("nft", "-f", str(whole))
    whole.write_text(text.replace("udp dport 3478 accept", "udp dport 3478 accept\n    tcp dport 9443 accept"))
    sh("nft", "-f", str(whole))
    assert "by hand" in ask("read")["problem"]
    refused("by hand", "stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
    step("a changed running firewall and a hand-edited file are reported and refused")

    # the whole table gone during a test: the timer loads the saved file
    reset(text)
    la.SECONDS = 6
    ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
    sh("nft", "delete", "table", "inet", "zentrust_host")
    time.sleep(6.8)
    assert la.live() == la.loaded(whole)
    assert ask("read")["last"]["result"] == "expired"
    step("the rollback also restores a firewall that was deleted during the test")

    # the command line beside managed rules
    la.SECONDS = 30
    view = ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, "lan0", https=True)])
    view = ask("confirm", revision=view["revision"])
    cli = lambda command, data="": sp.run([sys.executable, "-I", str(ROOT / "appliance/managed/operations.py"), command],
                                          input=data, text=True, capture_output=True)
    out = cli("network stage", "192.168.60.0/24\n")
    assert out.returncode == 0, out
    expect(admin=["https"], other=[], second=["https", "ssh"])
    refused("VM console", "stage", revision=view["revision"], rules=[rule(ADMIN, https=True)])
    assert "VM console" in ask("read")["problem"]
    out = cli("network confirm")
    assert out.returncode == 0, out
    view = ask("read")
    assert view["problem"] is None and view["rules"][1] == rule("192.168.60.0/24", https=True, ssh=True), view
    step("zt network stage adds its network to managed rules, and neither tool runs during the other's test")

    # and what a restart sees
    reset(text)
    if FULL:
        la.SECONDS = 90
        ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
        time.sleep(80)
        expect(admin=["https"], other=[], second=[])
        time.sleep(12)
        expect(admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"])
        assert ask("read")["last"]["result"] == "expired"
        step("the real 90-second test")
    ask("stage", revision=ask("read")["revision"], rules=[rule(ADMIN, https=True)])
    expect(admin=["https"], other=[], second=[])
    Path("/root/before.json").write_text(json.dumps(dict(file=la.digest(text), reach=dict(
        admin=["https", "ssh", "ping"], other=["https", "ssh", "ping"], second=["ping"]))))
    print("PASS, now restart the box with LAB_STEP=after-restart", flush=True)


main()
os._exit(0)
