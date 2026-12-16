#!/usr/bin/env python3
"""Full mesh of three clients: every pair, both directions, with evidence.

Runs on the lab of acceptance.py (the appliance VM, client containers a, b
and c with the installed zentrust-node package). Two layouts:

  shared LAN      a and c behind router A, b behind router B (two machines in
                  one office and one elsewhere; the VMware pilot is the case
                  where all share a LAN)
  three networks  each client behind a router of its own

A path counts as direct only when three things agree: the client's own
status says so and names the peer's address, the client's per-peer byte
counters grow on both ends, and the routers' packet counters show the test
traffic going to the peer's router and not to the relay. Traffic is ping
with a 1000-byte payload and a 2 MiB TCP transfer with a checksum.

Then: refused ports, relay fallback for one pair while the others stay
direct, restarts and a crash, a controller outage, policy withdrawn and
narrowed to one pair, and revocation with a fresh enrolment.
"""

import json
import os
import sys
import time

import acceptance as A

ctx = A.ctx
step = A.step
NAMES = ("a", "b", "c")
PAIRS = [(x, y) for x in NAMES for y in NAMES if x != y]
ROUTER = {"a": "a", "b": "b", "c": "a"}  # which router each client is behind
WAN = {"a": "203.0.113.11", "b": "203.0.113.12", "c": "203.0.113.13"}
LAN = {"a": "10.0.1.2", "b": "10.0.2.2", "c": "10.0.1.3"}
EDGE = "203.0.113.10"
OPEN_PORT, SHUT_PORT = 5201, 5202
PINGS, SIZE = 20, 1000
PAYLOAD = PINGS * SIZE

SERVER = r"""
import hashlib, socket, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=answer, args=(c,), daemon=True).start()
def answer(c):
    h = hashlib.sha256()
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            h.update(d)
        c.sendall(h.hexdigest().encode())
    except OSError: pass
    finally: c.close()
for p in (5201, 5202): threading.Thread(target=serve, args=(p,)).start()
"""
CLIENT = r"""
import hashlib, os, socket, sys
ip, port, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
data = os.urandom(size)
s = socket.create_connection((ip, port), timeout=5); s.settimeout(30)
s.sendall(data); s.shutdown(socket.SHUT_WR)
got = b""
while True:
    d = s.recv(1024)
    if not d: break
    got += d
sys.exit(0 if got.decode() == hashlib.sha256(data).hexdigest() else 3)
"""


def start_servers():
    for n in NAMES:
        A.run(["docker", "exec", "-d", f"zt-{n}", "python3", "-c", SERVER])
    for n in NAMES:
        for port in (OPEN_PORT, SHUT_PORT):
            A.wait(f"{n} listens on {port}", lambda n=n, p=port: transfer(n, "127.0.0.1", p, 1000), 15)


def transfer(src, ip, port, size):
    p = A.run(["docker", "exec", f"zt-{src}", "python3", "-c", CLIENT, ip, str(port), str(size)], check=False, timeout=60)
    return p.returncode == 0


def tcp(src, dst, port=OPEN_PORT, size=2 * 1024 * 1024):
    return transfer(src, A.OVERLAY[dst], port, size)


def big_pings(src, dst):
    """(sent, received) with a 1000-byte payload."""
    p = A.client(src, f"ping -n -q -c {PINGS} -i 0.1 -s {SIZE} -W 2 {A.OVERLAY[dst]}", check=False, timeout=60)
    for line in p.stdout.splitlines():
        if "packets transmitted" in line:
            w = line.replace(",", "").split()
            return int(w[0]), int(w[3])
    return PINGS, 0


# ---- what each client puts on the wire -----------------------------------------

BULK = 2 * 1024 * 1024  # the measured transfer
SLACK = BULK // 100     # what may take the other path meanwhile (control, probes)


def underlay(n):
    """The addresses peer n can be reached at from another client."""
    return {LAN[n], WAN[ROUTER[n]]}


def count_packets(n):
    """Fresh counters inside client n for UDP to and from each peer, UDP to
    and from the relay, TLS to and from the controller (control channel,
    relay over TLS), and UDP from port 3478 of any address but the edge's
    (in_stray: answers a client must drop)."""
    others = [o for o in NAMES if o != n]
    names = [f"{d}_{o}" for o in others for d in ("out", "in")]
    names += ["out_relay", "in_relay", "out_tls", "in_tls", "in_stray"]
    rules = []
    for o in others:
        addrs = ", ".join(sorted(underlay(o)))
        rules.append(f"oifname eth0 ip daddr {{ {addrs} }} meta l4proto udp counter name out_{o}")
        rules.append(f"iifname eth0 ip saddr {{ {addrs} }} meta l4proto udp counter name in_{o}")
    rules += [f"oifname eth0 ip daddr {EDGE} udp dport 3478 counter name out_relay",
              f"iifname eth0 ip saddr {EDGE} udp sport 3478 counter name in_relay",
              f"oifname eth0 ip daddr {EDGE} tcp dport {{ 443, 8443 }} counter name out_tls",
              f"iifname eth0 ip saddr {EDGE} tcp sport {{ 443, 8443 }} counter name in_tls",
              # answers from the edge port but another address: a client drops them
              f"iifname eth0 ip saddr != {EDGE} udp sport 3478 counter name in_stray"]
    text = "table inet meshcount {\n" + "".join(f" counter {c} {{ }}\n" for c in names)
    text += " chain o { type filter hook output priority 0; policy accept;\n"
    text += "".join(f"  {r}\n" for r in rules if r.startswith("oif")) + " }\n"
    text += " chain i { type filter hook input priority 0; policy accept;\n"
    text += "".join(f"  {r}\n" for r in rules if r.startswith("iif")) + " }\n}\n"
    A.client(n, "nft delete table inet meshcount 2>/dev/null; true", check=False)
    A.run(["docker", "exec", "-i", f"zt-{n}", "nft", "-f", "-"], input=text)


def counters(n):
    out = json.loads(A.client(n, "nft -j list counters table inet meshcount").stdout)
    return {c["counter"]["name"]: c["counter"]["bytes"] for c in out["nftables"] if "counter" in c}


def peer(src, dst):
    return next((p for p in A.status(src).get("peers", []) if p["name"] == f"lab-{dst}"), {})


def is_direct(src, dst):
    """The status names the address this peer really has from here."""
    path = peer(src, dst).get("path") or ""
    if ROUTER[src] == ROUTER[dst]:
        return path.startswith(f"direct {LAN[dst]}:")
    return path.startswith(f"direct {WAN[ROUTER[dst]]}:")


def is_relay(src, dst):
    return (peer(src, dst).get("path") or "").startswith("relay")


def paths():
    return {f"{x}->{y}": peer(x, y).get("path") or "none" for x, y in PAIRS}


def wait_direct(pairs, timeout=90):
    try:
        return A.wait("direct paths", lambda: all(is_direct(x, y) for x, y in pairs), timeout, 0.5)
    except RuntimeError as e:
        raise RuntimeError(f"not all direct: {paths()}") from e


def prove(src, dst, expect):
    """Proves the path src -> dst with real traffic, measured at both ends.

    Pings first (all must be answered). Then a 2 MiB TCP transfer whose
    receiver confirms a SHA-256 of the data, with both clients' own counters
    reset just before it and read just after; judge() says where it went.
    Both ends must report the expected peer path before and after, and the
    relay transport each end reports must not change during the transfer."""
    want = is_direct if expect == "direct" else is_relay
    if not (want(src, dst) and want(dst, src)):
        raise RuntimeError(f"{src}->{dst}: wanted {expect} before the traffic; {paths()}")
    sent, got = big_pings(src, dst)
    if got != sent:
        raise RuntimeError(f"{src}->{dst}: {got} of {sent} pings answered; {paths()}")
    t_before = {n: A.status(n).get("relay_transport") for n in (src, dst)}
    for n in (src, dst):
        count_packets(n)
    wb_s, wb_d = peer(src, dst), peer(dst, src)
    if not tcp(src, dst, size=BULK):
        raise RuntimeError(f"{src}->{dst}: the 2 MiB TCP transfer failed; {paths()}")
    cs, cd = counters(src), counters(dst)
    time.sleep(1.5)  # the status file is written every second
    wa_s, wa_d = peer(src, dst), peer(dst, src)
    wg = {"src_tx": wa_s["tx_bytes"] - wb_s["tx_bytes"], "dst_rx": wa_d["rx_bytes"] - wb_d["rx_bytes"]}
    transports = {n: A.status(n).get("relay_transport") for n in (src, dst)}
    bad, summary = judge(src, dst, expect, cs, cd, transports, wg)
    if transports != t_before:
        bad.append(f"relay transport changed during the transfer: {t_before} -> {transports}")
    if not (want(src, dst) and want(dst, src)):
        bad.append(f"path after the traffic: {paths()}")
    if bad:
        raise RuntimeError(f"{src}->{dst}: wanted {expect}: {'; '.join(bad)}")
    return f"{got}/{sent} pings; {summary}"


def judge(src, dst, expect, cs, cd, transports, wg):
    """Where the 2 MiB went, from both ends' own counters (cs at src, cd at
    dst, each reset just before the transfer).

    The peer path is what carries the payload: direct = UDP between the two
    clients; relay = through the controller's edge. How a client reaches the
    edge (its relay_transport: UDP 3478, or the TLS stream on 8443 when UDP
    to the edge is silent) is a separate thing, and only matters on the relay
    path: there each end's payload must be on the transport that end
    reports.

    Direct: >= 2 MiB out of src to dst and into dst from src; at most SLACK
    at either end, either direction, on relay UDP and on TLS (TLS then only
    carries the control channel).
    Relay: >= 2 MiB out of src on its relay transport and into dst on its
    relay transport; at most SLACK on direct UDP between them at either end,
    either direction, and on the relay transport an end does not use.
    Both: WireGuard counters grew by >= 2 MiB at src (tx) and dst (rx).
    Returns (problems, summary)."""
    def edge(t):
        return "relay" if t == "udp" else "tls"
    e = {"src": cs, "dst": cd}
    peer_of = {"src": dst, "dst": src}
    bad, on, off = [], {}, {}
    if expect == "direct":
        on = {"src out": cs[f"out_{dst}"], "dst in": cd[f"in_{src}"]}
        for end, c in e.items():
            for d in ("out", "in"):
                off[f"{end} {d} relay UDP"] = c[f"{d}_relay"]
                off[f"{end} {d} TLS"] = c[f"{d}_tls"]
    else:
        if None in transports.values():
            bad.append(f"no relay transport reported: {transports}")
        ts, td = edge(transports.get(src)), edge(transports.get(dst))
        on = {f"src out {ts}": cs[f"out_{ts}"], f"dst in {td}": cd[f"in_{td}"]}
        for end, c in e.items():
            used = ts if end == "src" else td
            other = "tls" if used == "relay" else "relay"
            for d in ("out", "in"):
                off[f"{end} {d} direct UDP"] = c[f"{d}_{peer_of[end]}"]
                off[f"{end} {d} {other}"] = c[f"{d}_{other}"]
    short = {k: v for k, v in on.items() if v < BULK}
    if short:
        bad.append(f"the {expect} path carried less than 2 MiB: {short}")
    over = {k: v for k, v in off.items() if v > SLACK}
    if over:
        bad.append(f"more than {SLACK} B off the {expect} path: {over}")
    if min(wg.values()) < BULK:
        bad.append(f"WireGuard counters grew by {wg}")
    if bad:
        bad.append(f"on path {on}, off path {off}, relay transports {transports}")
    summary = (f"2 MiB {expect}: " + ", ".join(f"{k} {v} B" for k, v in on.items())
               + f"; off path max {max(off.values())} B; relay transports {transports}")
    return bad, summary


def prove_all(pairs=None, expect="direct"):
    return {f"{x}->{y}": prove(x, y, expect) for x, y in (pairs or PAIRS)}


def cut(x, y):
    return not A.pings(x, y, 1) and not tcp(x, y, size=1000)


def running(n):
    """A live zt-node process; one that exited but was not reaped is not."""
    return A.client(n, "pgrep -r R,S,D -x zt-node", check=False).returncode == 0


def controller_ready():
    A.wait("controller answers", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 120, 2)


def settle():
    """Puts the lab in its normal state before a step, so one failed step
    does not fail the next ones. Returns what it had to repair."""
    fixed = []
    controller_ready()
    for n in NAMES:
        if not running(n):
            fixed.append(f"client {n} was down")
            A.start_node(n)
        A.wait(f"{n} up", lambda n=n: A.status(n).get("state") == "up", 60)
        if not all(transfer(n, "127.0.0.1", p, 1000) for p in (OPEN_PORT, SHUT_PORT)):
            fixed.append(f"test server on {n} was down")
            A.client(n, "pkill -x python3", check=False)
            A.run(["docker", "exec", "-d", f"zt-{n}", "python3", "-c", SERVER])
            A.wait(f"{n} listens", lambda n=n: all(transfer(n, "127.0.0.1", p, 1000) for p in (OPEN_PORT, SHUT_PORT)), 15)
    if not all(peer(x, y) for x, y in PAIRS):
        time.sleep(5)
        if not all(peer(x, y) for x, y in PAIRS):
            fixed.append("rules were missing")
            mesh_rule()
            A.wait("all peers visible", lambda: all(peer(x, y) for x, y in PAIRS), 60)
    return fixed


def mesh_rule():
    api = ctx["api"]
    for r in api.ok("GET", "/api/rules"):
        api.ok("DELETE", f"/api/rules/{r['id']}")
    api.ok("POST", "/api/rules", {"name": "lab mesh", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["icmp", f"tcp:{OPEN_PORT}"]})


# ---- steps ---------------------------------------------------------------------

@step("rules: the three lab devices may ping each other and use TCP 5201")
def rules():
    ctx["rule_tcp"] = ctx["api"].ok("POST", "/api/rules", {"name": "lab tcp", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": [f"tcp:{OPEN_PORT}"]})["id"]


def enrol(n):
    A.client(n, "pkill -x zt-node; rm -rf /var/lib/zentrust-node/*; true", check=False)
    A.client(n, f"zt-node enrol --controller {A.DEVICE_URL} --pin '{ctx['pin']}' --setup-key '{ctx['keys']['lab']}' --name lab-{n}")
    A.start_node(n)
    A.wait(f"{n} up", lambda: A.status(n).get("state") == "up", 60)
    A.OVERLAY[n] = A.status(n)["overlay_ip"]
    A.DEV_ID[n] = next(d["id"] for d in ctx["api"].ok("GET", "/api/devices") if d["name"] == f"lab-{n}" and d["state"] == "approved")


@step("three clients enrolled from clean, all on the version under test")
def enrol_three():
    for n in NAMES:
        enrol(n)
    start_servers()
    return {n: A.client(n, "zt-node --version").stdout.strip() for n in NAMES}


@step("shared LAN: a and c behind one router, b elsewhere", kind="simulated")
def shared_lan():
    # a<->c (same LAN) and a direct path for at least one of them to b are
    # required. Both clients use UDP port 41641, so the router must remap one
    # of them per destination; whether that one gets a direct path to b
    # depends on the router, so it is reported, and its traffic must flow.
    t = wait_direct([("a", "c"), ("c", "a")])
    time.sleep(20)
    out = {"lan_direct_after_seconds": t, **prove_all([("a", "c"), ("c", "a")])}
    kinds = {}
    for x in ("a", "c"):
        kind = "direct" if is_direct(x, "b") and is_direct("b", x) else "relay"
        kinds[f"{x}<->b"] = kind
        if kind == "direct":
            out.update(prove_all([(x, "b"), ("b", x)]))
        elif not (A.pings(x, "b") and A.pings("b", x) and tcp(x, "b") and tcp("b", x)):
            raise RuntimeError(f"no traffic {x}<->b: {paths()}")
    out.update(kinds)
    if "direct" not in kinds.values():
        raise RuntimeError(f"neither a nor c is direct to b: {paths()}")
    return out


def watch_recovery(n, timeout=120):
    """After client n's network changed: when traffic is back, and every
    change of path until all pairs are direct."""
    t0, last, seen, traffic = time.time(), {}, [], None
    mine = [p for p in PAIRS if n in p]
    while time.time() - t0 < timeout:
        now = paths()
        t = round(time.time() - t0, 1)
        seen += [f"{t}s {k} {v}" for k, v in now.items() if last.get(k) != v and n in k]
        last = now
        if traffic is None and all(A.pings(x, y, 1) for x, y in mine):
            traffic = round(time.time() - t0, 1)
        if all(is_direct(x, y) for x, y in PAIRS):
            return {"traffic_back_after_seconds": traffic, "all_direct_after_seconds": t, "path_changes": seen}
        time.sleep(0.5)
    raise RuntimeError(f"not all direct after {timeout} s: {seen}")


@step("three networks: every pair direct in both directions, proven on the wire", kind="simulated")
def full_mesh():
    A.topo("third-nat")
    ROUTER["c"], LAN["c"] = "c", "10.0.3.2"
    moved = watch_recovery("c")
    log = A.client("c", "grep -E 'address|control|channel|WARN' /var/log/zt-node.log | sed 's/\\x1b\\[[0-9;]*m//g' | tail -12", check=False).stdout
    A.log(f"   c's log after the move:\n{log}")
    moved["c_log"] = [l[11:130] for l in log.splitlines()[-6:]]
    out = prove_all()
    if not all(peer(x, y).get("post_quantum") for x, y in PAIRS):
        raise RuntimeError("a pair has no post-quantum key")
    return {"post_quantum": "all pairs", **out, "move": moved}


@step("a port no rule allows is refused between every pair")
def port_denied():
    leaks = [f"{x}->{y}" for x, y in PAIRS if tcp(x, y, SHUT_PORT, 1000)]
    broken = [f"{x}->{y}" for x, y in PAIRS if not tcp(x, y, OPEN_PORT, 1000)]
    if leaks or broken:
        raise RuntimeError(f"open by mistake: {leaks}; allowed port failed: {broken}")
    return {"tcp_5202": "refused, 6 of 6 (the server is listening)", "tcp_5201": "allowed, 6 of 6"}


@step("relay fallback for a<->b only; the other pairs stay direct; then direct again", kind="simulated")
def one_pair_relayed():
    ab = [("a", "b"), ("b", "a")]
    rest = [p for p in PAIRS if p not in ab]
    A.topo("block-direct")
    try:
        t = A.wait("a<->b on the relay", lambda: all(is_relay(x, y) for x, y in ab), 60, 0.5)
        out = {"relay_after_seconds": t, **prove_all(ab, "relay"), **prove_all(rest)}
    finally:
        A.topo("unblock-direct")
    out["direct_again_seconds"] = wait_direct(PAIRS)
    prove_all(ab)
    return out


@step("each client restarted, then one killed: the mesh comes back direct")
def restarts():
    out = {}
    for n, sig in (("a", "TERM"), ("b", "TERM"), ("c", "TERM"), ("b", "KILL")):
        mine = [p for p in PAIRS if n in p]
        others = [p for p in PAIRS if n not in p]
        A.client(n, f"pkill -{sig} -x zt-node", check=False)
        t_exit = A.wait(f"{n} stopped", lambda: not running(n), 15, 0.2)
        A.client(n, "rm -f /var/lib/zentrust-node/status.json")
        if any(A.pings(x, y, 1) for x, y in mine):
            raise RuntimeError(f"traffic with {n} while its client is stopped")
        prove_all(others)
        t0 = time.time()
        A.start_node(n)
        A.wait(f"{n} answers everyone", lambda: A.status(n).get("state") == "up" and all(A.pings(x, y, 1) for x, y in mine), 120)
        t_traffic = round(time.time() - t0, 1)
        wait_direct(PAIRS, 120)
        out[f"{n} {sig}"] = f"exited after {t_exit} s; traffic after {t_traffic} s, all direct after {round(time.time() - t0, 1)} s"
    prove_all()
    return out


@step("controller stopped for a minute: direct traffic goes on between all pairs")
def controller_outage():
    A.appliance("sudo systemctl stop zentrust-controller")
    try:
        prove_all()
        time.sleep(60)
        out = prove_all()
    finally:
        A.appliance("sudo systemctl start zentrust-controller")
        controller_ready()
    A.wait("all online again", lambda: sum(d["online"] for d in ctx["api"].ok("GET", "/api/devices") if d["id"] in A.DEV_ID.values()) == 3, 90, 2)
    wait_direct(PAIRS)
    return out


@step("policy: no rule, no traffic; a rule for one pair opens only that pair")
def policy_denial():
    api = ctx["api"]
    for r in api.ok("GET", "/api/rules"):
        api.ok("DELETE", f"/api/rules/{r['id']}")
    t1 = A.wait("no client has a peer", lambda: not any(peer(x, y) for x, y in PAIRS), 60, 0.2)
    still = [f"{x}->{y}" for x, y in PAIRS if not cut(x, y)]
    if still:
        raise RuntimeError(f"no rule, but traffic {still}")
    a, b = f"device:{A.DEV_ID['a']}", f"device:{A.DEV_ID['b']}"
    one_way = api.ok("POST", "/api/rules", {"name": "a to b", "src": [a], "dst": [b], "ports": ["icmp", f"tcp:{OPEN_PORT}"]})["id"]
    t2 = A.wait("a reaches b", lambda: A.pings("a", "b", 1) and tcp("a", "b"), 60, 1)
    time.sleep(3)
    open_by_mistake = [f"{x}->{y}" for x, y in PAIRS if (x, y) != ("a", "b") and not cut(x, y)]
    if open_by_mistake:
        raise RuntimeError(f"the rule for a->b also opened {open_by_mistake}")
    api.ok("DELETE", f"/api/rules/{one_way}")
    mesh_rule()
    t3 = A.wait("the whole mesh is back", lambda: all(A.pings(x, y, 1) for x, y in PAIRS), 60, 1)
    wait_direct(PAIRS)
    prove_all()
    return {"all_peers_gone_after_seconds": t1, "then_refused": "6 of 6", "one_pair_open_after_seconds": t2, "other_five_directions": "refused", "mesh_back_after_seconds": t3}


@step("revoking c cuts it from both peers; a<->b unaffected; c enrolled again rejoins direct")
def revocation():
    t0 = time.time()
    ctx["api"].ok("POST", f"/api/devices/{A.DEV_ID['c']}/revoke", {})
    A.wait("a and b drop c", lambda: not peer("a", "c") and not peer("b", "c"), 30, 0.5)
    t = round(time.time() - t0, 1)
    reach = [f"{x}->{y}" for x, y in PAIRS if "c" in (x, y) and not cut(x, y)]
    if reach:
        raise RuntimeError(f"revoked device still has {reach}")
    A.wait("c says revoked", lambda: A.status("c").get("state") == "revoked", 30)
    prove_all([("a", "b"), ("b", "a")])
    enrol("c")
    t2 = A.wait("c reaches both again", lambda: all(A.pings(x, y, 1) for x, y in PAIRS), 60, 1)
    wait_direct(PAIRS)
    return {"cut_after_seconds": t, "back_after_new_enrolment_seconds": t2, **prove_all()}


def main():
    os.makedirs(A.OUT, exist_ok=True)
    A.log_f = open(os.path.join(A.OUT, "run.log"), "w")
    needed = [A.check_appliance, A.mfa, A.policy_setup, rules, enrol_three]
    for s in needed + [shared_lan, full_mesh, port_denied, one_pair_relayed, restarts, controller_outage, policy_denial, revocation]:
        fixed = []
        if s not in needed:
            try:
                fixed = settle()
            except Exception as e:  # noqa: BLE001
                fixed = [f"could not restore the lab: {str(e)[:300]}"]
        r = s()
        if fixed:
            r["lab_repaired_first"] = fixed
            A.log(f"   before this step: {fixed}")
        if r["result"] != "PASS" and s in needed:
            break  # nothing after this can work
    with open(os.path.join(A.OUT, "results.json"), "w") as f:
        json.dump(A.results, f, indent=2)
    with open(os.path.join(A.OUT, "results.md"), "w") as f:
        f.write("| Step | Result | Kind | Seconds | Detail |\n| --- | --- | --- | --- | --- |\n")
        for r in A.results:
            detail = {k: v for k, v in r.items() if k not in ("step", "result", "kind", "seconds")}
            f.write(f"| {r['step']} | {r['result']} | {r['kind']} | {r['seconds']} | {json.dumps(detail)} |\n")
    failed = [r["step"] for r in A.results if r["result"] != "PASS"]
    A.log(f"done: {len(A.results) - len(failed)} passed, {len(failed)} failed {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
