#!/usr/bin/env python3
"""Windows and Linux in one mesh: the installed Windows service (from the
MSI) and two Linux clients, every pair in both directions.

Runs on a disposable Windows machine with WSL 2. The controller and the two
Linux clients (the .debs under test) run inside WSL, the clients in network
namespaces on a routed LAN of their own (10.9.0.0/24), so packets between
Windows and Linux cross the real Windows network stack, Wintun and the WSL
virtual switch. Linux packet counters show which way they went.

    python lab/acceptance/mesh_windows.py <wsl-distro> <dir with the .debs>

The MSI must be installed with ZT_SERVICE_ARGS="--tpm software up
--windows-service" and not enrolled yet. Destructive for the machine.
"""

import json
import re
import os
import secrets
import subprocess
import sys
import tempfile
import time

DISTRO, DEBS = sys.argv[1], os.path.abspath(sys.argv[2])
EXE = r"C:\Program Files\ZenTrust\zt-node.exe"
L_IP = {"l1": "10.9.0.2", "l2": "10.9.0.3"}
NAMES = ("win", "l1", "l2")
PAIRS = [(x, y) for x in NAMES for y in NAMES if x != y]
OPEN_PORT, SHUT_PORT = 5201, 5202
COUNT, SIZE = 10, 1000
PAYLOAD = COUNT * SIZE
DB = "postgres:///zentrust?host=/var/run/postgresql"


def wsl(script, stdin=b"", check=True, timeout=600):
    """Runs a bash script in WSL as root. Bytes, so no CRLF reaches bash."""
    p = subprocess.run(["wsl", "-d", DISTRO, "-u", "root", "-e", "bash", "/root/run-stdin"],
                       input=f"{len(script.encode())}\n".encode() + script.encode() + stdin, capture_output=True, timeout=timeout)
    out, err = p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"in WSL ({p.returncode}): {(err or out).strip()[-400:]}")
    return subprocess.CompletedProcess([], p.returncode, out, err)


def ps(script, check=True):
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                       env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"})
    if check and p.returncode != 0:
        raise RuntimeError(f"PowerShell: {(p.stderr or p.stdout).strip()[-400:]}")
    return p.stdout.strip()


PROCS = {}  # name -> (process, log file)


def spawn(name, script):
    """A long-running program in WSL, held by its own wsl.exe so it neither
    dies with a finished session nor fails unseen; its output goes to a log."""
    subprocess.run(["wsl", "-d", DISTRO, "-u", "root", "-e", "tee", f"/root/{name}.sh"], check=True,
                   stdout=subprocess.DEVNULL, input=script.encode())
    path = os.path.join(os.environ["ZT_LAB_OUT"], f"{name}.log")
    with open(path, "ab") as f:
        PROCS[name] = (subprocess.Popen(["wsl", "-d", DISTRO, "-u", "root", "-e", "bash", f"/root/{name}.sh"],
                                        stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT), path)


def log_tail(name, size=450):
    with open(PROCS[name][1], "rb") as f:
        return f.read().decode(errors="replace").strip()[-size:]


def spawned(name, ready, timeout):
    """Waits until ready(); a program that exits fails at once, with its log."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        code = PROCS[name][0].poll()
        if code is not None:
            raise RuntimeError(f"{name} exited with {code}: {log_tail(name)}")
        try:
            if ready():
                return
        except OSError:
            pass
        time.sleep(1)
    sockets = wsl("ss -Hltn | awk '{print $4}' | tr '\\n' ' '", check=False).stdout.strip()
    raise RuntimeError(f"{name} runs but is not ready after {timeout} s; listening: {sockets}; log: {log_tail(name)}")


keep = subprocess.Popen(["wsl", "-d", DISTRO, "-u", "root", "-e", "sleep", "infinity"])
subprocess.run(["wsl", "-d", DISTRO, "-u", "root", "-e", "tee", "/root/run-stdin"], check=True, stdout=subprocess.DEVNULL,
               input=b'read -r n; s=$(head -c "$n"); eval "$s"\n')
EDGE = wsl("ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1").stdout.strip()
WIN = wsl("ip -4 route show default | awk '{print $3; exit}'").stdout.strip()
# the Windows client may be reached on any address of the machine
WIN_IPS = ps("(Get-NetIPAddress -AddressFamily IPv4).IPAddress | Where-Object { $_ -notlike '127.*' -and $_ -notlike '169.254.*' }").split()

tmp = tempfile.mkdtemp()
os.environ["ZT_ADMIN_URL"] = f"https://{EDGE}:9443"
os.environ["ZT_LAB_SECRETS"] = tmp
os.environ["ZT_ADMIN_PASSWORD_FILE"] = os.path.join(tmp, "admin.pw")
os.environ.setdefault("ZT_LAB_OUT", os.path.abspath("out"))
os.makedirs(os.environ["ZT_LAB_OUT"], exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acceptance as A  # noqa: E402

ctx, step = A.ctx, A.step
from mesh3 import BULK, CLIENT, SERVER, judge  # noqa: E402


# ---- the three clients -----------------------------------------------------------

def status(n):
    if n == "win":
        p = subprocess.run([EXE, "status"], capture_output=True, text=True)
        out = p.stdout
    else:
        out = wsl(f"cat /var/lib/zt-{n}/status.json", check=False).stdout
    try:
        return json.loads(out)
    except ValueError:
        return {}


def peer(src, dst):
    return next((p for p in status(src).get("peers", []) if p["name"] == f"mesh-{dst}"), {})


def paths():
    return {f"{x}->{y}": peer(x, y).get("path") or "none" for x, y in PAIRS}


def addresses(n):
    return WIN_IPS if n == "win" else [L_IP[n]]


def is_direct(x, y):
    path = peer(x, y).get("path") or ""
    return any(path.startswith(f"direct {ip}:") for ip in addresses(y))


def is_relay(x, y):
    return (peer(x, y).get("path") or "").startswith("relay")


def start_linux(n):
    spawn(f"node-{n}", f"exec ip netns exec {n} zt-node --state-dir /var/lib/zt-{n} --control-socket /run/zt-{n}.sock up --no-dns\n")


def stop(n):
    if n == "win":
        ps("Stop-Service ZenTrust")
    else:
        wsl(f"pkill -f 'state-dir /var/lib/zt-{n} ' || true")
        PROCS[f"node-{n}"][0].wait(15)
        wsl(f"rm -f /var/lib/zt-{n}/status.json")


def start(n):
    if n == "win":
        ps("Start-Service ZenTrust")
    else:
        start_linux(n)


LAST_PING = {"out": ""}


def ping(src, dst, count=1, size=32):
    ip = A.OVERLAY[dst]
    if src == "win":
        p = subprocess.run(["ping", "-n", str(count), "-l", str(size), "-w", "2000", ip], capture_output=True, text=True)
        LAST_PING["out"] = p.stdout
        return p.stdout.count("TTL=")
    # -O reports each missing answer, so a loss shows which one it was
    p = wsl(f"ip netns exec {src} ping -n -O -c {count} -i 0.2 -s {size} -W 2 {ip}", check=False)
    LAST_PING["out"] = p.stdout
    return next((int(l.replace(",", "").split()[3]) for l in p.stdout.splitlines() if "packets transmitted" in l), 0)


def tcp(src, dst, port=OPEN_PORT, size=2 * 1024 * 1024):
    ip = A.OVERLAY[dst]
    if src == "win":
        return subprocess.run([sys.executable, "-c", CLIENT, ip, str(port), str(size)], capture_output=True).returncode == 0
    return wsl(f"cat >/tmp/client.py; ip netns exec {src} python3 /tmp/client.py {ip} {port} {size}", CLIENT.encode(), check=False).returncode == 0


def cut(x, y):
    return not ping(x, y) and not tcp(x, y, size=1000)




def count_packets(n):
    """Fresh counters for what end n puts on the wire and receives: UDP to
    and from each peer, UDP to and from the relay, TLS to and from the
    controller. A Linux client is counted in its own namespace; Windows on
    the WSL side of the virtual switch (eth0), which all its packets to the
    controller, the relay and the Linux clients cross."""
    others = [o for o in NAMES if o != n]
    if n == "win":
        out_dev, in_dev, table = 'iifname "eth0"', 'oifname "eth0"', "meshwin"
        hooks = {"o": ("forward", "input"), "i": ("forward", "output")}
    else:
        out_dev, in_dev, table = 'oifname "eth0"', 'iifname "eth0"', "meshcount"
        hooks = {"o": ("output",), "i": ("input",)}
    rules = {"o": [], "i": []}
    for o in others:
        addrs = ", ".join(addresses(o))
        rules["o"].append(f"{out_dev} ip daddr {{ {addrs} }} meta l4proto udp counter name out_{o}")
        rules["i"].append(f"{in_dev} ip saddr {{ {addrs} }} meta l4proto udp counter name in_{o}")
    rules["o"] += [f"{out_dev} ip daddr {EDGE} udp dport 3478 counter name out_relay",
                   f"{out_dev} ip daddr {EDGE} tcp dport 8443 counter name out_tls"]
    rules["i"] += [f"{in_dev} ip saddr {EDGE} udp sport 3478 counter name in_relay",
                   f"{in_dev} ip saddr {EDGE} tcp sport 8443 counter name in_tls",
                   # answers from the edge port but another address: a client drops them
                   f"{in_dev} ip saddr != {EDGE} udp sport 3478 counter name in_stray"]
    names = [f"{d}_{o}" for o in others for d in ("out", "in")] + ["out_relay", "in_relay", "out_tls", "in_tls", "in_stray"]
    text = f"table inet {table} {{\n" + "".join(f" counter {c} {{ }}\n" for c in names)
    for d, hs in hooks.items():
        for h in hs:
            text += f" chain {d}_{h} {{ type filter hook {h} priority 0; policy accept;\n"
            text += "".join(f"  {r}\n" for r in rules[d]) + " }\n"
    text += "}\n"
    ns = "" if n == "win" else f"ip netns exec {n} "
    wsl(f"{ns}nft delete table inet {table} 2>/dev/null; {ns}nft -f - <<'NFT'\n{text}NFT\n")


def counters(n, what="bytes"):
    ns, table = ("", "meshwin") if n == "win" else (f"ip netns exec {n} ", "meshcount")
    out = json.loads(wsl(f"{ns}nft -j list counters table inet {table}").stdout)
    return {c["counter"]["name"]: c["counter"][what] for c in out["nftables"] if "counter" in c}


def answer_sequence(out):
    """One character per ping in order: "R" answered, "x" missing, so a
    loss shows where it was (the first ping, or in the middle)."""
    seq = []
    for l in out.splitlines():
        l = l.strip()
        if "TTL=" in l or " bytes from " in l:
            seq.append("R")
        elif l.startswith(("Reply from", "Request timed out", "General failure", "Destination host unreachable",
                           "no answer yet for icmp_seq", "PING: transmit failed")):
            seq.append("x")  # a Linux "no answer yet" may still be answered late
    return "".join(seq)


def ping_loss_detail(src, dst):
    """Where a lost ping went: each end's packets per channel during the
    pings (the counters were reset just before), each end's path, the
    order of answers, the ping's own non-answer lines, then 100 more pings
    as a measurement only (the pass rule stays all of COUNT) and the
    Windows log."""
    out = LAST_PING["out"]
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    detail = {
        "answers_in_order": answer_sequence(out),
        "packets": {n: {k: v for k, v in counters(n, "packets").items() if v} for n in (src, dst)},
        "paths": paths(),
        "ping_lines": [l for l in lines if not ("TTL=" in l or " bytes from " in l)][-12:],
    }
    got = ping(src, dst, 100, SIZE)
    detail["measurement_100_pings"] = {"answered": got, "answers_in_order": answer_sequence(LAST_PING["out"])}
    detail["paths_after"] = paths()
    if "win" in (src, dst):
        detail["win_node_log"] = win_log_tail(30).splitlines()
    return detail


def prove(src, dst, expect="direct"):
    """Proves the path src -> dst with real traffic, measured at both ends.

    Pings first (all must be answered). Then a 2 MiB TCP transfer whose
    receiver confirms a SHA-256 of the data, with both ends' counters reset
    just before it and read just after; mesh3.judge() says where it went.
    Both ends must report the expected peer path before and after, and the
    relay transport each end reports must not change during the transfer."""
    want = is_direct if expect == "direct" else is_relay
    if not (want(src, dst) and want(dst, src)):
        raise RuntimeError(f"{src}->{dst}: wanted {expect} before the traffic; {paths()}")
    for n in (src, dst):
        count_packets(n)
    got = ping(src, dst, COUNT, SIZE)
    if got != COUNT:
        detail = ping_loss_detail(src, dst)
        A.log(f"   {src}->{dst}: {got} of {COUNT} pings answered; " + json.dumps(detail))
        raise RuntimeError(f"{src}->{dst}: {got} of {COUNT} pings answered; {detail['paths']}")
    t_before = transports(src, dst)
    for n in (src, dst):
        count_packets(n)
    wb_s, wb_d = peer(src, dst), peer(dst, src)
    if not tcp(src, dst, size=BULK):
        raise RuntimeError(f"{src}->{dst}: the 2 MiB TCP transfer failed; {paths()}")
    cs, cd = counters(src), counters(dst)
    time.sleep(1.5)  # the Linux status files are written every second
    wa_s, wa_d = peer(src, dst), peer(dst, src)
    wg = {"src_tx": wa_s["tx_bytes"] - wb_s["tx_bytes"], "dst_rx": wa_d["rx_bytes"] - wb_d["rx_bytes"]}
    t_after = transports(src, dst)
    bad, summary = judge(src, dst, expect, cs, cd, t_after, wg)
    if t_after != t_before:
        bad.append(f"relay transport changed during the transfer: {t_before} -> {t_after}")
    if not (want(src, dst) and want(dst, src)):
        bad.append(f"path after the traffic: {paths()}")
    if bad:
        raise RuntimeError(f"{src}->{dst}: wanted {expect}: {'; '.join(bad)}")
    return f"{got}/{COUNT} pings; {summary}"


def transports(*names):
    """How each client reaches the edge for relaying: "udp" (3478) or "tcp"
    (the TLS stream it opens when UDP from the edge has been silent 25 s).
    Not the path to a peer."""
    return {n: status(n).get("relay_transport") for n in names}


def prove_all(pairs=None, expect="direct"):
    return {f"{x}->{y}": prove(x, y, expect) for x, y in (pairs or PAIRS)}


def wait_direct(timeout=120):
    try:
        return A.wait("direct paths", lambda: all(is_direct(x, y) for x, y in PAIRS), timeout, 1)
    except RuntimeError as e:
        raise RuntimeError(f"not all direct: {paths()}") from e


def settled(need=10, timeout=60):
    """Waits until all paths stayed direct for `need` samples in a row, and
    reports every time one did not."""
    good, dips, t0 = 0, [], time.time()
    while good < need:
        bad = {f"{x}->{y}": peer(x, y).get("path") or "none" for x, y in PAIRS if not is_direct(x, y)}
        good = 0 if bad else good + 1
        if bad:
            dips.append(f"{round(time.time() - t0, 1)}s {bad}")
        if time.time() - t0 > timeout:
            raise RuntimeError(f"paths do not settle: {dips[-4:]}")
        time.sleep(0.5)
    return f"left direct {len(dips)} times while settling {dips[:4]}" if dips else "stayed direct"


# ---- steps -----------------------------------------------------------------------

@step("controller and two Linux clients from the .debs, in WSL 2")
def linux_side():
    win_debs = DEBS.replace("\\", "/")
    debs = wsl(f"wslpath -a '{win_debs}'").stdout.strip()
    wsl(f"""set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null || echo 'some indexes failed'
mkdir -p /tmp/debs; cp '{debs}'/*.deb /tmp/debs/
apt-get install -y -q postgresql nftables iproute2 iputils-ping python3 tcpdump /tmp/debs/zentrust-controller_*.deb /tmp/debs/zentrust-node_*.deb >/tmp/apt.log 2>&1 || {{ tail -5 /tmp/apt.log >&2; exit 1; }}
systemctl stop zentrust-node zentrust-controller 2>/dev/null || true
service postgresql start >/dev/null
for i in $(seq 30); do runuser -u postgres -- pg_isready -q && break; sleep 1; done
cd /
runuser -u postgres -- createuser zentrust 2>/dev/null || true
runuser -u postgres -- createdb -O zentrust zentrust
install -d -m 0700 -o zentrust -g zentrust /var/lib/zentrust
sysctl -qw net.ipv4.ip_forward=1
modprobe tun 2>/dev/null || true
ip link add brmesh type bridge; ip addr add 10.9.0.1/24 dev brmesh; ip link set brmesh up
""", timeout=1200)
    for n, ip in L_IP.items():
        wsl(f"""set -e
ip netns add {n}; ip link add v{n} type veth peer name eth0 netns {n}; ip link set v{n} master brmesh up
ip -n {n} link set lo up; ip -n {n} addr add {ip}/24 dev eth0; ip -n {n} link set eth0 up; ip -n {n} route add default via 10.9.0.1
""")
    # Windows reaches the clients' LAN through WSL
    alias = ps(f"(Get-NetIPAddress -IPAddress {WIN}).InterfaceAlias")
    ps(f"New-NetRoute -DestinationPrefix 10.9.0.0/24 -InterfaceAlias '{alias}' -NextHop {EDGE} -PolicyStore ActiveStore | Out-Null")
    # The clients' LAN reaches Windows on the WSL switch only. The machine's
    # other addresses go through Windows' NAT for WSL, which gives the same
    # client a second, translated address: an artefact of this host.
    other = [ip for ip in WIN_IPS if ip != WIN]
    if other:
        wsl(f"""nft -f - <<'NFT'
table inet meshlan {{ chain f {{ type filter hook forward priority -20; policy accept;
ip saddr 10.9.0.0/24 ip daddr {{ {', '.join(other)} }} drop
}}
}}
NFT""")
    # lab diagnostics: every packet of the console port, headers only, so a
    # lost answer shows who closed the connection (kept to the first steps)
    spawn("pcap", "exec tcpdump -i any -nn -U -s 96 -w /root/console.pcap tcp port 9443\n")
    start_controller()
    pw = secrets.token_hex(16)
    with open(A.PW_FILE, "w") as f:
        f.write(pw)
    wsl(f"cd /; runuser -u zentrust -- env ZT_DATABASE_URL='{DB}' zt-controller create-user --username admin --role owner", pw.encode())
    ctx["pin"] = wsl(f"cd /; runuser -u zentrust -- zt-controller pin --state-dir /var/lib/zentrust --name {EDGE} 2>/dev/null").stdout.strip()
    return {"kernel": wsl("uname -r").stdout.strip(), "controller": wsl("zt-controller --version").stdout.strip(),
            "linux_client": wsl("zt-node --version").stdout.strip(),
            "windows_client": subprocess.run([EXE, "--version"], capture_output=True, text=True).stdout.strip(),
            "windows": ps("[Environment]::OSVersion.VersionString")}


def start_controller(edge_listen=None):
    """The edge (STUN and UDP relay) is bound to the address clients are given
    (--edge-public). WSL has two: eth0 (EDGE, which Windows reaches) and the
    clients' bridge. Bound to 0.0.0.0, the answers to l1 and l2 leave with the
    bridge address as source, and clients drop answers that are not from the
    edge they asked; after 25 s they relay over TLS instead. The finding step
    edge_on_every_address() shows that on purpose."""
    listen = edge_listen or EDGE
    # lab only: connection-level events too, so a dropped connection shows in the log
    spawn("controller", f"cd /; exec runuser -u zentrust -- env RUST_LOG=info,zt_controller::server=debug ZT_DATABASE_URL='{DB}' zt-controller serve --state-dir /var/lib/zentrust "
          f"--name {EDGE} --device-listen 0.0.0.0:8443 --admin-listen 0.0.0.0:9443 --edge-listen {listen}:3478 --edge-public {EDGE}:3478\n")
    spawned("controller", lambda: A.Api().call("GET", "/api/oidc/info")[0] == 200, 90)


def restart_controller(edge_listen=None):
    wsl("pkill -x zt-controller; for _ in $(seq 100); do pgrep -x zt-controller >/dev/null || exit 0; sleep 0.2; done; exit 1")
    PROCS["controller"][0].wait(timeout=30)
    start_controller(edge_listen)


@step("Windows service and Linux clients enrolled in one mesh")
def enrol():
    api = ctx["api"]
    api.ok("POST", "/api/rules", {"name": "mesh", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["icmp", f"tcp:{OPEN_PORT}"]})
    common = ["--controller", f"https://{EDGE}:8443", "--pin", ctx["pin"], "--setup-key", ctx["keys"]["lab"]]
    p = subprocess.run([EXE, "--tpm", "software", "enrol", *common, "--name", "mesh-win"], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Windows enrolment: {p.stderr.strip()[-300:]}")
    for n in L_IP:
        wsl(f"mkdir -p /var/lib/zt-{n}; chmod 700 /var/lib/zt-{n}; ip netns exec {n} zt-node --state-dir /var/lib/zt-{n} enrol "
            f"--controller {common[1]} --pin '{common[3]}' --setup-key '{common[5]}' --name mesh-{n}")
        start_linux(n)
    for n in NAMES:
        A.wait(f"{n} up", lambda n=n: status(n).get("state") == "up", 90)
        A.OVERLAY[n] = status(n)["overlay_ip"]
    for d in api.ok("GET", "/api/devices"):
        A.DEV_ID[d["name"].removeprefix("mesh-")] = d["id"]
    # written once: rewriting it while the first server still reads it
    # left l1 with an empty program (no listener) in one run
    wsl("cat >/tmp/server.py", SERVER.encode())
    for n in L_IP:
        spawn(f"server-{n}", f"exec ip netns exec {n} python3 /tmp/server.py\n")
    for n in L_IP:
        A.wait(f"{n} listens on {OPEN_PORT} and {SHUT_PORT}", lambda n=n: all(
            f":{p} " in wsl(f"ip netns exec {n} ss -Hltn 'sport = :{p}'", check=False).stdout + " " for p in (OPEN_PORT, SHUT_PORT)), 15, 0.5)
    ctx["server"] = subprocess.Popen([sys.executable, "-c", SERVER])


@step("2 x 300 requests from Windows with the body in a separate TLS record (at once, 20 ms later): every one answered")
def body_after_headers():
    """POST /api/logout (no session: 401, no sign-in attempt used) the way
    Python's urllib sends it: headers, then the body "{}" in a second write,
    so in a second TLS record. 0.0.17 answered some of these before reading
    the body, closed with it unread, and the kernel's reset made Windows lose
    the answer (fixed in 0.0.19 by reading every body first)."""
    import socket
    import ssl
    tls = ssl.create_default_context()
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    head = (f"POST /api/logout HTTP/1.1\r\nHost: {EDGE}:9443\r\nContent-Type: application/json\r\n"
            "X-Zentrust: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n").encode()
    out = {}
    for pause in (0, 0.02):
        lost, other = [], {}
        for i in range(300):
            try:
                with socket.create_connection((EDGE, 9443), timeout=10) as raw, tls.wrap_socket(raw) as c:
                    c.sendall(head)
                    if pause:
                        time.sleep(pause)
                    c.sendall(b"{}")
                    got = b""
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        got += d
            except OSError as e:
                lost.append(f"{i}: {type(e).__name__}")
                continue
            status = got.split(b" ", 2)[1].decode(errors="replace") if got.startswith(b"HTTP/1.1 ") else "none"
            if status == "none":
                lost.append(f"{i}: no answer")
            elif status != "401":
                other[status] = other.get(status, 0) + 1
        key = f"body_{int(pause * 1000)}ms_after_headers"
        out[key] = f"{300 - len(lost)} of 300 answered" + (f", lost {lost[:6]}" if lost else "") + (f", other {other}" if other else "")
    if any("lost" in v or "other" in v for v in out.values()):
        raise RuntimeError(json.dumps(out))
    return out


@step("finding: is a Windows client's mesh address reachable before its own firewall allows it")
def windows_firewall():
    A.wait("Windows reaches l1", lambda: ping("win", "l1"), 60)
    time.sleep(3)
    before = {"ping_l1_to_win": bool(ping("l1", "win")), "tcp_l1_to_win": tcp("l1", "win", size=1000)}
    profiles = ps("(Get-NetFirewallProfile | Where-Object Enabled -eq True).Name -join ','")
    # what an administrator adds to accept ping and one port from the mesh only
    ps("New-NetFirewallRule -DisplayName 'ZenTrust lab: ping from the mesh' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress 100.64.0.0/10 -Action Allow | Out-Null")
    ps(f"New-NetFirewallRule -DisplayName 'ZenTrust lab: TCP from the mesh' -Direction Inbound -Protocol TCP -LocalPort {OPEN_PORT},{SHUT_PORT} -RemoteAddress 100.64.0.0/10 -Action Allow | Out-Null")
    A.wait("l1 reaches Windows once its firewall allows ping", lambda: ping("l1", "win"), 30)
    return {"windows_firewall_profiles_on": profiles or "none", "before_the_rules": before, "after_the_rules": "reachable"}


@step("every pair direct in both directions, Windows and Linux, with traffic")
def full_mesh():
    t = wait_direct()
    return {"all_direct_after_seconds": t, **prove_all()}


@step("a port no rule allows is refused between every pair")
def port_denied():
    leaks = [f"{x}->{y}" for x, y in PAIRS if tcp(x, y, SHUT_PORT, 1000)]
    broken = [f"{x}->{y}" for x, y in PAIRS if not tcp(x, y, OPEN_PORT, 1000)]
    if leaks or broken:
        raise RuntimeError(f"open by mistake: {leaks}; allowed port failed: {broken}")
    return {"tcp_5202": "refused, 6 of 6", "tcp_5201": "allowed, 6 of 6"}


ONE = [("win", "l1"), ("l1", "win")]


def block_win_l1():
    """Drops UDP between Windows and l1 only, so that pair has to relay."""
    wsl(f"""nft -f - <<'NFT'
table inet meshblock {{ chain f {{ type filter hook forward priority -10; policy accept;
ip saddr {L_IP['l1']} ip daddr {{ {', '.join(WIN_IPS)} }} drop
ip saddr {{ {', '.join(WIN_IPS)} }} ip daddr {L_IP['l1']} drop
}}
}}
NFT""")


@step("every client reaches the edge over UDP, answered from the edge's own address")
def edge_udp():
    for n in NAMES:
        count_packets(n)
    time.sleep(35)  # past the 25 s after which a client relays over TLS; STUN goes every 10 s
    c, t = {n: counters(n) for n in NAMES}, transports(*NAMES)
    bad = [n for n in NAMES if t[n] != "udp" or c[n]["in_relay"] == 0 or c[n]["in_stray"] > 0]
    seen = {n: f"{c[n]['in_relay']} B from the edge, {c[n]['in_stray']} B from another address" for n in NAMES}
    if bad:
        raise RuntimeError(f"{bad} do not hear the edge over UDP: relay transports {t}; STUN answers {seen}")
    return {"relay_transports": t, "stun_answers_in_35_s": seen}


def pings_during_transfer(bulk, probe, count=50):
    """A measurement, not a pass rule: pings on one direct pair while a
    2 MiB transfer runs over the relay on another pair from the same
    Windows client. It shows whether relayed bulk traffic costs answers
    on the direct path (job 154021898158 lost one ping right after the
    relayed transfers). Each lost answer's position is reported."""
    import threading
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("transfer_ok", tcp(*bulk, size=BULK)))
    t.start()
    time.sleep(0.2)
    got = ping(*probe, count, SIZE)
    seq = answer_sequence(LAST_PING["out"])
    t.join(120)
    out = f"{got}/{count} answered, transfer {'ok' if res.get('transfer_ok') else 'FAILED'}"
    if got != count:
        out += f", order {seq}"
        A.log(f"   measured loss during the relayed transfer: {out}; paths {paths()}")
    return out


@step("relay fallback for win<->l1 only, the others stay direct; then direct again")
def relay():
    one = ONE
    rest = [p for p in PAIRS if p not in one]
    block_win_l1()
    try:
        t = A.wait("win<->l1 on the relay", lambda: all(is_relay(x, y) for x, y in one), 90, 1)
        out = {"relay_after_seconds": t, **prove_all(one, "relay"), **prove_all(rest)}
        out["measured_win_l2_pings_during_relay_transfer"] = pings_during_transfer(("win", "l1"), ("win", "l2"))
    finally:
        wsl("nft delete table inet meshblock")
    out["direct_again_seconds"] = wait_direct()
    prove_all(one)
    return out


@step("the Windows service and each Linux client restarted: the mesh comes back direct")
def restarts():
    out = {}
    for n in NAMES:
        mine = [p for p in PAIRS if n in p]
        stop(n)
        if any(ping(x, y) for x, y in mine if x != n):
            raise RuntimeError(f"{n} answers while its client is stopped")
        t0 = time.time()
        start(n)
        A.wait(f"{n} talks to everyone", lambda: all(ping(x, y) for x, y in mine), 120)
        t1 = round(time.time() - t0, 1)
        wait_direct()
        t2 = round(time.time() - t0, 1)
        out[n] = f"traffic after {t1} s, all direct after {t2} s, {settled()}"
    prove_all()
    return out


@step("policy withdrawn: no traffic between any pair; restored: direct again")
def policy():
    api = ctx["api"]
    for r in api.ok("GET", "/api/rules"):
        api.ok("DELETE", f"/api/rules/{r['id']}")
    A.wait("all six directions cut", lambda: all(cut(x, y) for x, y in PAIRS), 90)
    api.ok("POST", "/api/rules", {"name": "mesh", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["icmp", f"tcp:{OPEN_PORT}"]})
    A.wait("the mesh is back", lambda: all(ping(x, y) for x, y in PAIRS), 90)
    wait_direct()
    prove_all()
    return {"cut": "6 of 6", "back": "6 of 6, direct"}


@step("finding: edge on every address (the shipped default) on a two-address host; Linux falls back to TLS, mixed relay")
def edge_on_every_address():
    """appliance/controller.env ships --edge-listen 0.0.0.0:3478. Here the
    controller host has two addresses, and l1 and l2 reach EDGE through the
    other one: the edge answers them from the bridge address, they drop it,
    and relay over TLS. Windows reaches EDGE directly and stays on UDP. Then
    win<->l1 is forced onto the relay: Windows sends it over UDP, l1 gets it
    over TLS, each measured at its own end. The edge is bound to EDGE again
    after, and every client must be back on UDP."""
    restart_controller("0.0.0.0")
    try:
        for n in NAMES:
            count_packets(n)
        t = A.wait("l1 and l2 relay over TLS", lambda: transports("l1", "l2") == {"l1": "tcp", "l2": "tcp"}, 90, 1)
        c, tr = {n: counters(n) for n in NAMES}, transports(*NAMES)
        seen = {n: f"{c[n]['in_relay']} B from the edge, {c[n]['in_stray']} B from another address" for n in NAMES}
        wrong = [n for n in ("l1", "l2") if c[n]["in_stray"] == 0 or c[n]["in_relay"] > 0]
        if tr["win"] != "udp" or c["win"]["in_stray"] > 0 or wrong:
            raise RuntimeError(f"expected Windows on UDP and l1, l2 answered from another address: {tr}; STUN answers {seen}")
        block_win_l1()
        try:
            A.wait("win<->l1 on the relay", lambda: all(is_relay(x, y) for x, y in ONE), 90, 1)
            out = {"tls_fallback_after_seconds": t, "relay_transports": tr, "stun_answers": seen, **prove_all(ONE, "relay")}
        finally:
            wsl("nft delete table inet meshblock")
    finally:
        restart_controller()
    out["back_on_udp_seconds"] = A.wait("every client back on UDP", lambda: set(transports(*NAMES).values()) == {"udp"}, 90, 1)
    wait_direct()
    # Once (run 49932816937) Windows went back to relay for both peers about
    # 25 s after this restart, while they still saw it direct. Watch for it
    # and report every dip with its time; the proof below stays strict.
    out["after_restart"] = settled(need=40)
    if out["after_restart"] != "stayed direct":
        A.log("   Windows log after a dip:\n" + win_log_tail())
    prove_all(ONE)
    return out


@step("revoking the Windows device cuts it from both Linux peers; they stay connected")
def revoke():
    t0 = time.time()
    ctx["api"].ok("POST", f"/api/devices/{A.DEV_ID['win']}/revoke", {})
    A.wait("l1 and l2 drop Windows", lambda: not peer("l1", "win") and not peer("l2", "win"), 30, 0.5)
    t = round(time.time() - t0, 1)
    reach = [f"{x}->{y}" for x, y in PAIRS if "win" in (x, y) and not cut(x, y)]
    if reach:
        raise RuntimeError(f"revoked device still has {reach}")
    return {"cut_after_seconds": t, **prove_all([("l1", "l2"), ("l2", "l1")])}


def win_log_tail(lines=60):
    """The Windows service's own log (path changes are logged at info)."""
    path = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ZenTrust", "node.log")
    try:
        with open(path, "rb") as f:
            return "\n".join(f.read().decode(errors="replace").splitlines()[-lines:])
    except OSError as e:
        return f"not readable: {e}"


def diagnose():
    """After a failed step: is the controller the same process and still
    answering, or did it end? Logged, never retried."""
    out = {}
    if "controller" in PROCS:
        out["controller_process"] = "running" if PROCS["controller"][0].poll() is None else f"exited {PROCS['controller'][0].poll()}"
        out["controller_log_tail"] = log_tail("controller", 2000)
    out["pgrep"] = wsl("pgrep -a -x zt-controller || echo none", check=False).stdout.strip()
    out["kernel"] = wsl("dmesg 2>/dev/null | grep -iE 'killed process|out of memory|segfault|zt-' | tail -5", check=False).stdout.strip()
    try:
        out["oidc_info_now"] = A.Api().call("GET", "/api/oidc/info")[0]
    except OSError as e:
        out["oidc_info_now"] = f"no answer: {e}"
    out["console_sockets"] = wsl("ss -tnoi state all '( sport = :9443 )'", check=False).stdout.strip()[-1500:]
    # each client's own account of its paths (path changes are logged at info)
    out["win_node_log"] = win_log_tail()
    for n in ("l1", "l2"):
        if f"node-{n}" in PROCS:
            out[f"{n}_node_log"] = log_tail(f"node-{n}", 3000)
    out["paths_now"] = paths()
    # the server ends an idle connection after 15 s and logs it at debug
    time.sleep(20)
    if "controller" in PROCS:
        out["controller_log_20s_later"] = log_tail("controller", 1500)
    out["console_packets"] = wsl("tcpdump -nn -tttt -r /root/console.pcap 2>/dev/null | tail -60", check=False).stdout.strip()
    for k, v in out.items():
        A.log(f"   diagnosis, {k}:\n" + re.sub(r"\x1b\[[0-9;]*m", "", str(v)))


def main():
    os.makedirs(A.OUT, exist_ok=True)
    A.log_f = open(os.path.join(A.OUT, "run.log"), "w", encoding="utf-8")
    needed = [linux_side, A.mfa, A.policy_setup, enrol]
    try:
        # runs before the sign-in steps, so it is measured even when they fail
        ready = linux_side()["result"] == "PASS"
        if ready:
            body_after_headers()
        for s in (needed[1:] + [edge_udp, windows_firewall, full_mesh, port_denied, relay, restarts, policy,
                                edge_on_every_address, revoke]) if ready else []:
            r = s()
            if r["result"] != "PASS":
                diagnose()
                if s in needed:
                    break
    finally:
        with open(os.path.join(A.OUT, "results.json"), "w") as f:
            json.dump(A.results, f, indent=2)
        if "server" in ctx:
            ctx["server"].kill()
        for p, _ in PROCS.values():
            p.kill()
        keep.kill()
    failed = [r["step"] for r in A.results if r["result"] != "PASS"]
    A.log(f"done: {len(A.results) - len(failed)} passed, {len(failed)} failed {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
