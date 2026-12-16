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
from mesh3 import CLIENT, SERVER  # noqa: E402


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


def ping(src, dst, count=1, size=32):
    ip = A.OVERLAY[dst]
    if src == "win":
        p = subprocess.run(["ping", "-n", str(count), "-l", str(size), "-w", "2000", ip], capture_output=True, text=True)
        return p.stdout.count("TTL=")
    p = wsl(f"ip netns exec {src} ping -n -q -c {count} -i 0.2 -s {size} -W 2 {ip}", check=False)
    return next((int(l.replace(",", "").split()[3]) for l in p.stdout.splitlines() if "packets transmitted" in l), 0)


def tcp(src, dst, port=OPEN_PORT, size=2 * 1024 * 1024):
    ip = A.OVERLAY[dst]
    if src == "win":
        return subprocess.run([sys.executable, "-c", CLIENT, ip, str(port), str(size)], capture_output=True).returncode == 0
    return wsl(f"cat >/tmp/client.py; ip netns exec {src} python3 /tmp/client.py {ip} {port} {size}", CLIENT.encode(), check=False).returncode == 0


def cut(x, y):
    return not ping(x, y) and not tcp(x, y, size=1000)


BULK = 2 * 1024 * 1024  # the measured transfer
SLACK = BULK // 100     # what may take the other path meanwhile (control, probes)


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
                   f"{in_dev} ip saddr {EDGE} tcp sport 8443 counter name in_tls"]
    names = [f"{d}_{o}" for o in others for d in ("out", "in")] + ["out_relay", "in_relay", "out_tls", "in_tls"]
    text = f"table inet {table} {{\n" + "".join(f" counter {c} {{ }}\n" for c in names)
    for d, hs in hooks.items():
        for h in hs:
            text += f" chain {d}_{h} {{ type filter hook {h} priority 0; policy accept;\n"
            text += "".join(f"  {r}\n" for r in rules[d]) + " }\n"
    text += "}\n"
    ns = "" if n == "win" else f"ip netns exec {n} "
    wsl(f"{ns}nft delete table inet {table} 2>/dev/null; {ns}nft -f - <<'NFT'\n{text}NFT\n")


def counters(n):
    ns, table = ("", "meshwin") if n == "win" else (f"ip netns exec {n} ", "meshcount")
    out = json.loads(wsl(f"{ns}nft -j list counters table inet {table}").stdout)
    return {c["counter"]["name"]: c["counter"]["bytes"] for c in out["nftables"] if "counter" in c}


def prove(src, dst, expect="direct"):
    """Proves the path src -> dst with real traffic, measured at both ends.

    Pings first (all must be answered). Then a 2 MiB TCP transfer, and only
    around it, both ends' counters: the expected path must carry at least
    2 MiB out of src and into dst, and the other path at most 1 % of that, at
    either end and in either direction. TLS to the controller is reported
    apart: it carries the control channel, and relay frames only when a
    client relays over TLS, which none may be doing here. Both ends must
    report the expected path before and after."""
    want = is_direct if expect == "direct" else is_relay
    if not (want(src, dst) and want(dst, src)):
        raise RuntimeError(f"{src}->{dst}: wanted {expect} before the traffic; {paths()}")
    got = ping(src, dst, COUNT, SIZE)
    if got != COUNT:
        raise RuntimeError(f"{src}->{dst}: {got} of {COUNT} pings answered; {paths()}")
    for n in (src, dst):
        count_packets(n)
    wb_s, wb_d = peer(src, dst), peer(dst, src)
    if not tcp(src, dst, size=BULK):
        raise RuntimeError(f"{src}->{dst}: the 2 MiB TCP transfer failed; {paths()}")
    cs, cd = counters(src), counters(dst)
    time.sleep(1.5)  # the Linux status files are written every second
    wa_s, wa_d = peer(src, dst), peer(dst, src)
    m = {"src_out_direct": cs[f"out_{dst}"], "dst_in_direct": cd[f"in_{src}"],
         "src_in_direct": cs[f"in_{dst}"], "dst_out_direct": cd[f"out_{src}"],
         "src_out_relay": cs["out_relay"], "dst_in_relay": cd["in_relay"],
         "src_in_relay": cs["in_relay"], "dst_out_relay": cd["out_relay"],
         "tls": sum(c[k] for c in (cs, cd) for k in ("out_tls", "in_tls"))}
    wg = {"src_tx": wa_s["tx_bytes"] - wb_s["tx_bytes"], "dst_rx": wa_d["rx_bytes"] - wb_d["rx_bytes"]}
    on, off = ("direct", "relay") if expect == "direct" else ("relay", "direct")
    worst_off = max(m[f"{e}_{d}_{off}"] for e in ("src", "dst") for d in ("out", "in"))
    bad = []
    if m[f"src_out_{on}"] < BULK or m[f"dst_in_{on}"] < BULK:
        bad.append(f"the {on} path carried less than 2 MiB")
    if worst_off > SLACK:
        bad.append(f"the {off} path carried more than {SLACK} B")
    if min(wg.values()) < BULK:
        bad.append(f"WireGuard counters grew by {wg}")
    transports = {n: status(n).get("relay_transport") for n in (src, dst)}
    if "tcp" in transports.values():
        bad.append(f"a client relays over TLS: {transports}")
    if not (want(src, dst) and want(dst, src)):
        bad.append(f"path after the traffic: {paths()}")
    if bad:
        raise RuntimeError(f"{src}->{dst}: wanted {expect}: {'; '.join(bad)}; bytes {m}")
    return (f"{got}/{COUNT} pings; 2 MiB: {m[f'src_out_{on}']} B out of {src} and {m[f'dst_in_{on}']} B into {dst} {on}, "
            f"{worst_off} B max {off}, {m['tls']} B TLS control")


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
apt-get install -y -q postgresql nftables iproute2 iputils-ping python3 /tmp/debs/zentrust-controller_*.deb /tmp/debs/zentrust-node_*.deb >/tmp/apt.log 2>&1 || {{ tail -5 /tmp/apt.log >&2; exit 1; }}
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


def start_controller():
    spawn("controller", f"cd /; exec runuser -u zentrust -- env ZT_DATABASE_URL='{DB}' zt-controller serve --state-dir /var/lib/zentrust "
          f"--name {EDGE} --device-listen 0.0.0.0:8443 --admin-listen 0.0.0.0:9443 --edge-listen 0.0.0.0:3478 --edge-public {EDGE}:3478\n")
    spawned("controller", lambda: A.Api().call("GET", "/api/oidc/info")[0] == 200, 90)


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
    for n in L_IP:
        wsl("cat >/tmp/server.py", SERVER.encode())
        spawn(f"server-{n}", f"exec ip netns exec {n} python3 /tmp/server.py\n")
    ctx["server"] = subprocess.Popen([sys.executable, "-c", SERVER])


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


@step("relay fallback for win<->l1 only, the others stay direct; then direct again")
def relay():
    one = [("win", "l1"), ("l1", "win")]
    rest = [p for p in PAIRS if p not in one]
    wsl(f"""nft -f - <<'NFT'
table inet meshblock {{ chain f {{ type filter hook forward priority -10; policy accept;
ip saddr {L_IP['l1']} ip daddr {{ {', '.join(WIN_IPS)} }} drop
ip saddr {{ {', '.join(WIN_IPS)} }} ip daddr {L_IP['l1']} drop
}}
}}
NFT""")
    try:
        t = A.wait("win<->l1 on the relay", lambda: all(is_relay(x, y) for x, y in one), 90, 1)
        out = {"relay_after_seconds": t, **prove_all(one, "relay"), **prove_all(rest)}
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


def main():
    os.makedirs(A.OUT, exist_ok=True)
    A.log_f = open(os.path.join(A.OUT, "run.log"), "w", encoding="utf-8")
    needed = [linux_side, A.mfa, A.policy_setup, enrol]
    try:
        for s in needed + [windows_firewall, full_mesh, port_denied, relay, restarts, policy, revoke]:
            if s()["result"] != "PASS" and s in needed:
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
