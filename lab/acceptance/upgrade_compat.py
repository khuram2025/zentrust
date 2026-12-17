#!/usr/bin/env python3
"""Upgrade, compatibility and rollback run for a new ZenTrust version.

Starts from an appliance and clients installed with the BASE packages (for
example the build staged for the VMware pilot) and drives:

  1. the appliance upgraded in place to NEXT with apt (old clients keep
     working, identity, devices and audit trail kept),
  2. old clients on the new controller, and old and new clients mixed,
     on the direct path and on the UDP relay; old clients with a health
     check kind they do not know (from 0.0.4),
  3. the relay over TLS: no UDP at all, an HTTPS-only network (port 443),
     and a relay connection that dies silently,
  4. rollback: the appliance and a client back to BASE, enrolment and audit
     trail kept (from 0.0.6 the appliance with appliance/rollback.sh, which
     restores the database dump taken before the upgrade when NEXT added
     database migrations),
  5. forward to NEXT again, then the regular acceptance steps on the
     upgraded appliance.

Uses the same lab and environment as acceptance.py, plus:
  ZT_BASE_DIR   directory with the BASE zentrust-controller and zentrust-node .debs
  ZT_NEXT_DIR   directory with the NEXT .debs
Clients a, b and c must have been created from the BASE node package
(topology.sh up <base node .deb>) and the appliance installed from the
BASE controller package.
"""

import json
import os
import sys
import time

import acceptance as A

BASE_DIR = os.environ.get("ZT_BASE_DIR", "")
NEXT_DIR = os.environ.get("ZT_NEXT_DIR", "")
HTTPS_URL = os.environ.get("ZT_DEVICE_URL_443", "https://203.0.113.10")
ctx = A.ctx
step = A.step


def deb(kind, where):
    d = BASE_DIR if where == "base" else NEXT_DIR
    f = next(f for f in sorted(os.listdir(d)) if f.startswith(f"zentrust-{kind}_") and f.endswith(".deb"))
    return os.path.join(d, f), f.split("_")[1]


def ctl_version():
    return A.appliance("zt-controller --version").stdout.strip()


def node_version(n):
    return A.client(n, "zt-node --version").stdout.strip()


def install_controller(where):
    path, version = deb("controller", where)
    name = os.path.basename(path)
    A.scp_to_appliance(path, f"/tmp/{name}")
    t0 = time.time()
    # the same command an administrator runs; --allow-downgrades only
    # matters for the rollback
    A.appliance(
        "set -e; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades "
        f"-o Dpkg::Options::=--force-confnew /tmp/{name} >/dev/null; rm -f /tmp/{name}"
    )
    A.wait("controller answers", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 90, 2)
    got = ctl_version()
    if not got.endswith(version):
        raise RuntimeError(f"controller is {got}, wanted {version}")
    return got, round(time.time() - t0, 1)


def install_node(n, where):
    path, version = deb("node", where)
    A.run(["docker", "cp", path, f"zt-{n}:/tmp/zentrust-node.deb"])
    # dpkg, as on a client without network access to a mirror; it takes
    # a downgrade with a warning
    A.client(n, "dpkg -i /tmp/zentrust-node.deb >/dev/null 2>&1 && rm -f /tmp/zentrust-node.deb")
    # the old process's status file would read "up" before the new one starts
    A.client(n, "pkill -x zt-node; sleep 0.5; rm -f /var/lib/zentrust-node/status.json", check=False)
    A.start_node(n)  # zentrust-node.service is restarted by the package on real systems
    A.wait(f"{n} up on {version}", lambda: A.status(n).get("state") == "up", 90)
    got = node_version(n)
    if not got.endswith(version):
        raise RuntimeError(f"{n} runs {got}, wanted {version}")
    return got


def owner_signs_in():
    """The owner signs in as a person does, with the password and a code from
    the authenticator set up before the upgrade; without a code the sign-in
    is refused. A code is single use, so a code already spent waits for the
    next time step."""
    pw = open(A.PW_FILE).read().strip()
    seed = open(os.path.join(A.SECRETS, "admin.totp")).read().strip()
    s, _ = A.Api().call("POST", "/api/login", {"username": "admin", "password": pw})
    if s != 401:
        raise RuntimeError(f"the owner signed in without an authenticator code ({s})")
    last = None
    for _ in range(3):
        s, me = A.Api().call("POST", "/api/login", {"username": "admin", "password": pw, "totp": A.totp(seed)})
        if s == 200 and isinstance(me, dict) and me.get("mfa_ok"):
            return "password and the same authenticator: signed in; without a code: refused"
        last = (s, me)
        time.sleep(31 - int(time.time()) % 30)
    raise RuntimeError(f"the owner could not sign in with the authenticator: {last}")


def identity():
    """What must survive an upgrade or a rollback."""
    api = ctx["api"]
    pin = A.appliance(
        "sudo -u zentrust env ZT_TPM=device:/dev/tpmrm0 zt-controller pin --state-dir /var/lib/zentrust --name 203.0.113.10 2>/dev/null"
    ).stdout.strip()
    devices = sorted((d["id"], d["name"], d["state"], d.get("overlay_ip")) for d in api.ok("GET", "/api/devices"))
    users = sorted((u["username"], u.get("role")) for u in api.ok("GET", "/api/users"))
    chain = api.ok("GET", "/api/audit/verify")
    settings = api.ok("GET", "/api/settings")
    # the access rules as an administrator wrote them (fields every version has)
    rules = sorted((r["id"], r["name"], tuple(r["src"]), tuple(r["dst"]), tuple(r["ports"]), r.get("enabled", True))
                   for r in api.ok("GET", "/api/rules"))
    return {"pin": pin, "devices": devices, "users": users, "audit": chain, "settings": settings, "rules": rules,
            "owner": owner_signs_in() if os.path.exists(os.path.join(A.SECRETS, "admin.totp")) else None}


def same_identity(before, after, to_newer=True):
    """to_newer: after runs the same or a newer version than before (an
    upgrade, or forward again), so it must still have every setting before
    had; a rollback to an older version may show fewer."""
    if after["pin"] != before["pin"]:
        raise RuntimeError("the controller pin changed")
    if after["devices"] != before["devices"]:
        raise RuntimeError(f"devices changed: {before['devices']} -> {after['devices']}")
    if after["users"] != before["users"]:
        raise RuntimeError(f"users or their roles changed: {before['users']} -> {after['users']}")
    if after["audit"].get("broken_at") is not None:
        raise RuntimeError(f"audit chain broken at {after['audit']['broken_at']}")
    if after["audit"]["entries"] < before["audit"]["entries"]:
        raise RuntimeError("audit entries were lost")
    # settings both versions know must be the same (a newer version may add
    # settings with their defaults; an older one does not show those)
    common = sorted(set(before["settings"]) & set(after["settings"]))
    changed = [k for k in common if before["settings"][k] != after["settings"][k]]
    dropped = sorted(set(before["settings"]) - set(after["settings"])) if to_newer else []
    if changed or dropped or not common:
        raise RuntimeError(f"settings changed: {changed}, dropped: {dropped}, in common: {len(common)}")
    if after["rules"] != before["rules"]:
        raise RuntimeError(f"access rules changed: {before['rules']} -> {after['rules']}")
    if before["owner"] and not after["owner"]:
        raise RuntimeError("no owner sign-in check after the change")
    return {"pin": "unchanged", "devices_kept": len(after["devices"]),
            "users_kept": f"{len(after['users'])}, same roles",
            "settings": f"{len(common)} unchanged" + ("" if to_newer else " (those the older version knows)"),
            "rules_kept": len(after["rules"]), "owner": after["owner"] or "not set up yet",
            "audit_entries": f"{before['audit']['entries']} -> {after['audit']['entries']}, chain intact"}


def transport(n):
    return A.status(n).get("relay_transport") or "none"


def both_ways(x, y):
    for src, dst in ((x, y), (y, x)):
        if not A.pings(src, dst):
            detail = json.dumps(ping_detail(x, y))
            # the step's error is cut at 600 characters: the whole detail goes to the log
            A.log(f"   overlay ping {src}->{dst} failed, detail: {detail}")
            paths = {n: A.path_to(n, o) for n, o in ((x, y), (y, x))}
            raise RuntimeError(f"overlay ping {src}->{dst} failed; paths {paths}; detail in the log")


def ping_detail(x, y):
    """Each end's own view when an overlay ping fails: its path to the
    other, how it reaches the relay, its version and its last log lines."""
    out = {}
    for n, o in ((x, y), (y, x)):
        log = A.client(n, "tail -n 12 /var/log/zt-node.log", check=False).stdout
        out[n] = {"path": A.path_to(n, o), "relay_transport": transport(n), "version": node_version(n),
                  "log": [l[-200:] for l in log.splitlines()]}
    return out


def wait_direct(x, y, timeout=60):
    return A.wait(f"direct {x}<->{y}", lambda: A.path_to(x, y).startswith("direct") and A.path_to(y, x).startswith("direct"), timeout)


def wait_relay_both(x, y, timeout=45, every=1.0, path_to=None):
    """Wait until BOTH ends send to the other over the relay, in the same
    poll. Each end chooses its own path, so until the slower one switches,
    its replies still go to the blocked direct path and a ping fails
    although the relay works. Both ends are read on every poll: an end
    that was on the relay once and went back to direct does not count.
    Returns the seconds until both were on the relay in one poll, and
    when each end was first seen there (timing only, never used to
    decide)."""
    path_to = path_to or A.path_to
    t0, seen = time.time(), {}

    def both():
        now = {n: path_to(n, o).startswith("relay") for n, o in ((x, y), (y, x))}
        for n, relayed in now.items():
            if relayed:
                seen.setdefault(n, round(time.time() - t0, 1))
        return all(now.values())

    together = A.wait(f"relay {x}<->{y} at both ends", both, timeout, every)
    return together, seen


def relay_detour(x, y):
    A.topo("block-direct")
    try:
        together, seen = wait_relay_both(x, y)
        both_ways(x, y)
    finally:
        A.topo("unblock-direct")
    t2 = wait_direct(x, y)
    return {"relay_after_seconds": together, "relay_first_seen_seconds": seen,
            "back_to_direct_seconds": t2}


def restrict(what):
    A.topo("restrict", what)


def unrestrict(*what):
    for w in what:
        A.topo("unrestrict", w)


# ---- steps -------------------------------------------------------------------

@step("baseline versions: appliance and clients from the BASE packages")
def baseline():
    v = {"appliance": ctl_version(), **{n: node_version(n) for n in ("a", "b", "c")}}
    base = deb("controller", "base")[1]
    if not all(x.endswith(base) for x in v.values()):
        raise RuntimeError(f"not all on {base}: {v}")
    ctx["before_upgrade"] = identity()
    return {"versions": v}


@step("upgrade: appliance from BASE to NEXT with apt; identity, devices and audit trail kept")
def upgrade_appliance():
    before = ctx["before_upgrade"]
    old = ctl_version()
    # 0.0.1 has no 443 redirect; from 0.0.3 the installer or package has it
    had_443 = A.appliance("sudo nft list table inet zentrust_devices_443", check=False).returncode == 0
    new, secs = install_controller("next")
    kept = same_identity(before, identity())
    states = A.appliance("systemctl is-active zentrust-controller postgresql nftables apparmor auditd zentrust-backup.timer", check=False).stdout.split()
    if any(x != "active" for x in states):
        raise RuntimeError(f"services after upgrade: {states}")
    profile = A.appliance(
        "sudo aa-status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"profiles\"].get(\"zt-controller\"))'"
    ).stdout.strip()
    if profile != "enforce":
        raise RuntimeError(f"zt-controller AppArmor profile is {profile} after the upgrade")
    if A.appliance("sudo nft list table inet zentrust_devices_443", check=False).returncode != 0:
        raise RuntimeError("no 443 redirect on the appliance firewall after the upgrade")
    dump = "not kept (NEXT is before 0.0.6)"
    if has_rollback_script():
        base = deb("controller", "base")[1]
        dumps = A.appliance("sudo ls -l /var/backups/zentrust-pre-upgrade").stdout
        if f"zentrust-db_{base}_" not in dumps or "-rw------- 1 root root" not in dumps:
            raise RuntimeError(f"no root-only database dump from {base} after the upgrade: {dumps}")
        dump = f"kept from {base}, root only"
    t = A.wait("old clients a and b talk", lambda: A.pings("a", "b", 1), 90, 2)
    return {"appliance": f"{old} -> {new}", "back_after_seconds": secs, **kept,
            "firewall": ("443 redirect kept" if had_443 else "443 redirect added by the package") + ", SSH session kept",
            "database_dump_before_upgrade": dump,
            "old_clients_talk_after_seconds": t}


@step("compatibility: BASE clients on the NEXT controller, direct and UDP relay", kind="simulated")
def old_clients_new_controller():
    t = wait_direct("a", "b")
    both_ways("a", "b")
    return {"clients": node_version("a"), "direct_after_seconds": t, **relay_detour("a", "b")}


def version_tuple(v):
    core = v.split()[-1].split("-")[0]
    return tuple(int(x) for x in core.split("."))


def newer_kinds():
    """Whether the NEXT controller has the health check kinds from 0.0.4."""
    return version_tuple(deb("controller", "next")[1]) >= (0, 0, 4)


def base_knows_newer_kinds():
    """Whether the BASE clients already run the kinds from 0.0.4."""
    return version_tuple(deb("node", "base")[1]) >= (0, 0, 4)


def has_rollback_script():
    """From 0.0.6 the controller package keeps a database dump before an
    upgrade and ships appliance/rollback.sh to go back with it."""
    return version_tuple(deb("controller", "next")[1]) >= (0, 0, 6)


def device(n):
    return next(d for d in ctx["api"].ok("GET", "/api/devices") if d["id"] == A.DEV_ID[n])


SB = {"name": "lab-secure-boot", "description": "newer kind", "platforms": ["linux"], "spec": {"kind": "secure_boot"}}


@step("compatibility: a health check kind from 0.0.4 (secure_boot) with BASE clients")
def newer_checks_old_clients():
    if not newer_kinds():
        return {"not_applicable": f"NEXT is {deb('controller', 'next')[1]}; the newer kinds start in 0.0.4"}
    api = ctx["api"]
    serial = A.status("a").get("map_serial") or 0
    api.ok("POST", "/api/posture-checks", {**SB, "required": False})
    try:
        return old_client_with_newer_kind(api, serial)
    finally:
        # removed whatever happened, so later steps can create it again
        api.call("DELETE", "/api/posture-checks/lab-secure-boot")


def old_client_with_newer_kind(api, serial):
    listed = [c["name"] for c in api.ok("GET", f"/api/devices/{A.DEV_ID['a']}/access").get("posture_checks") or []]
    if base_knows_newer_kinds():
        # BASE 0.0.4 or later runs the kind: it is handed the check and stays up
        if "lab-secure-boot" not in listed:
            raise RuntimeError(f"a BASE client that runs secure_boot was not handed the check: {listed}")
        A.wait("a reports secure_boot", lambda: any(r["name"] == "lab-secure-boot" for r in device("a").get("posture") or []), 90, 2)
        if A.status("a").get("state") != "up":
            raise RuntimeError(f"a is {A.status('a').get('state')} with the check in place")
        return {"clients": node_version("a"), "handed_the_check": True,
                "note": "BASE already runs the 0.0.4 kinds, so the check is sent and reported"}
    if "lab-secure-boot" in listed:
        raise RuntimeError(f"a BASE client was handed a kind it cannot read: {listed}")
    # required: a is quarantined, so it gets a new map while the check exists
    api.ok("PUT", "/api/posture-checks/lab-secure-boot", {**SB, "required": True})
    A.wait("a quarantined", lambda: device("a")["quarantine"], 60, 2)
    reason = device("a")["quarantine"]
    if "cannot run secure_boot checks; needs 0.0.4" not in reason:
        raise RuntimeError(f"unexpected quarantine reason: {reason}")
    A.wait("a takes the new map", lambda: (A.status("a").get("map_serial") or 0) > serial, 60, 1)
    A.wait("a cut off from b", lambda: not A.pings("a", "b", 1), 30)
    if A.status("a").get("state") != "up":
        raise RuntimeError(f"a is {A.status('a').get('state')} with the newer check in place")
    api.ok("DELETE", "/api/posture-checks/lab-secure-boot")
    t0 = time.time()
    A.wait("a released", lambda: not device("a")["quarantine"], 60, 2)
    A.wait("a reaches b", lambda: A.pings("a", "b", 1), 30)
    return {"clients": node_version("a"), "left_out_of_map": True, "reason": reason,
            "map_accepted": "yes (serial went up, connection kept)", "released_after_seconds": round(time.time() - t0, 1)}


@step("compatibility: NEXT client a with BASE client b, direct and UDP relay", kind="simulated")
def mixed_clients():
    old = node_version("a")
    t0 = time.time()
    new = install_node("a", "next")
    A.wait("a reaches b", lambda: A.pings("a", "b", 1), 60, 1)
    back = round(time.time() - t0, 1)
    t = wait_direct("a", "b")
    both_ways("a", "b")
    return {"a": f"{old} -> {new} (enrolment kept)", "b": node_version("b"), "restart_to_traffic_seconds": back,
            "direct_after_seconds": t, **relay_detour("a", "b")}


@step("relay over TLS: NAT A drops all UDP; NEXT client a relays through the controller", kind="simulated")
def tls_relay_no_udp():
    restrict("udp")
    try:
        t = A.wait("a on the relay over TLS", lambda: transport("a") == "tcp", 90)
        A.wait("relay path a->b", lambda: A.path_to("a", "b").startswith("relay"), 30)
        both_ways("a", "b")
        c_state = A.status("c")
        # 0.0.1 has no relay over TLS (and reports no transport); 0.0.3 has
        if c_state.get("relay_transport"):
            c_note = (f"BASE client c ({node_version('c')}, same network) also relays over TLS: "
                      f"state {c_state.get('state')}, relay transport {c_state.get('relay_transport')}")
        else:
            c_note = (f"BASE client c ({node_version('c')}, same network) has no relay over TLS: "
                      f"state {c_state.get('state')}, relay transport n/a")
    finally:
        unrestrict("udp")
    t2 = A.wait("a back on UDP", lambda: transport("a") == "udp", 90)
    t3 = wait_direct("a", "b", 90)
    both_ways("a", "b")
    return {"tls_relay_after_seconds": t, "back_on_udp_seconds": t2, "direct_again_seconds": t3, "note": c_note}


@step("relay over TLS on an HTTPS-only network: enrol and relay through port 443", kind="simulated")
def https_only():
    api = ctx["api"]
    install_node("c", "next")
    for d in api.ok("GET", "/api/devices"):
        if d["name"] == "lab-c":
            api.ok("DELETE", f"/api/devices/{d['id']}")
    restrict("udp")
    restrict("https")
    try:
        A.client("c", "pkill -x zt-node; rm -rf /var/lib/zentrust-node/*; true", check=False)
        t0 = time.time()
        A.client("c", f"zt-node enrol --controller {HTTPS_URL} --pin '{ctx['pin']}' --setup-key '{ctx['keys']['lab']}' --name lab-c")
        A.start_node("c")
        A.wait("c up", lambda: A.status("c").get("state") == "up", 90)
        A.OVERLAY["c"] = A.status("c")["overlay_ip"]
        t = A.wait("c on the relay over TLS", lambda: transport("c") == "tcp", 90)
        A.wait("c reaches b", lambda: A.pings("c", "b", 1), 60, 2)
        both_ways("c", "b")
        enrol_to_traffic = round(time.time() - t0, 1)
    finally:
        unrestrict("https", "udp")
    A.wait("a recovers once the network opens", lambda: A.pings("a", "b", 1), 120, 2)
    return {"enrolled_via": "https://<appliance>:443 (redirected to the device listener)", "tls_relay_after_seconds": t,
            "enrol_to_traffic_seconds": enrol_to_traffic, "c": node_version("c")}


@step("relay over TLS: a connection that dies silently is noticed and replaced", kind="simulated")
def dead_relay_connection():
    restrict("udp")
    try:
        A.wait("a and c on the relay over TLS", lambda: transport("a") == "tcp" and transport("c") == "tcp", 90)
        A.wait("relay path a->b", lambda: A.path_to("a", "b").startswith("relay"), 45)
        A.wait("a reaches b over the relay", lambda: A.pings("a", "b", 1), 30, 1)
        both_ways("a", "b")
        restrict("tcp")
        t0 = time.time()
        try:
            A.wait("a notices the dead relay connection", lambda: transport("a") != "tcp", 100)
        finally:
            noticed = round(time.time() - t0, 1)
            unrestrict("tcp")
        t1 = time.time()
        A.wait("a reconnects the relay over TLS", lambda: transport("a") == "tcp", 100)
        A.wait("a reaches b again", lambda: A.pings("a", "b", 1), 60, 2)
        back = round(time.time() - t1, 1)
    finally:
        unrestrict("tcp", "udp")
    wait_direct("a", "b", 90)
    return {"dead_connection_noticed_seconds": noticed, "relay_back_after_tcp_returned_seconds": back}


@step("rollback: appliance back to BASE; identity, devices and audit trail kept")
def rollback_appliance():
    before = identity()
    old = ctl_version()
    if has_rollback_script():
        got, secs, how = rollback_with_script()
        if how == "database restored":
            # back to the database as it was just before the upgrade: what
            # changed since is gone by design, the rest must be the same
            before = ctx["before_upgrade"]
    else:
        got, secs = install_controller("base")
        how = "apt (no database migration between the versions)"
    kept = same_identity(before, identity(), to_newer=False)
    t = A.wait("a (NEXT) and b (BASE) talk", lambda: A.pings("a", "b", 1), 90, 2)
    wait_direct("a", "b", 90)
    both_ways("a", "b")
    # the daily backup still works on the rolled-back appliance
    r = A.appliance("sudo systemctl start zentrust-backup.service && systemctl show -p Result --value zentrust-backup.service")
    if r.stdout.strip() != "success":
        raise RuntimeError(f"backup after rollback: {r.stdout.strip()}")
    return {"appliance": f"{old} -> {got}", "how": how, "back_after_seconds": secs, **kept,
            "next_client_on_base_controller": "direct, UDP", "traffic_after_seconds": t, "backup_after_rollback": "success"}


def rollback_with_script():
    """The documented way back from 0.0.6: rollback.sh from the installed
    package, with the BASE package and the dump the upgrade kept."""
    path, version = deb("controller", "base")
    name = os.path.basename(path)
    dumps = A.appliance("sudo ls /var/backups/zentrust-pre-upgrade").stdout.split()
    if not any(d.startswith(f"zentrust-db_{version}_") for d in dumps):
        raise RuntimeError(f"the upgrade kept no database dump from {version}: {dumps}")
    A.scp_to_appliance(path, f"/tmp/{name}")
    t0 = time.time()
    out = A.appliance(f"sudo /usr/share/zentrust/appliance/rollback.sh --yes /tmp/{name}; rc=$?; rm -f /tmp/{name}; exit $rc").stdout
    A.log(out)
    A.wait("controller answers", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 90, 2)
    got = ctl_version()
    if not got.endswith(version):
        raise RuntimeError(f"controller is {got}, wanted {version}")
    how = "database restored" if "database restored from" in out else "package only (same schema)"
    if how == "database restored":
        # the newer database is kept until dropped; drop it as the runbook says
        kept = [l.split()[-1] for l in out.splitlines() if "sudo -u postgres dropdb" in l]
        if not kept:
            raise RuntimeError("rollback.sh restored the database but named no kept database")
        A.appliance(f"sudo -u postgres dropdb {kept[0]}")
    return got, round(time.time() - t0, 1), how


@step("rollback: client a back to BASE with its enrolment kept")
def rollback_client():
    dev = A.status("a")
    old = node_version("a")
    got = install_node("a", "base")
    A.wait("a reaches b", lambda: A.pings("a", "b", 1), 60, 1)
    after = A.status("a")
    if after.get("overlay_ip") != dev.get("overlay_ip") or after.get("wg_key") != dev.get("wg_key"):
        raise RuntimeError("client a lost its enrolment on the downgrade")
    wait_direct("a", "b", 90)
    both_ways("a", "b")
    return {"a": f"{old} -> {got}", "enrolment": "kept (same overlay address and key)"}


@step("forward again: appliance and all clients to NEXT")
def forward_again():
    # the state a real appliance ends in after a rollback and a new upgrade
    before = identity()
    got, secs = install_controller("next")
    kept = same_identity(before, identity())
    vers = {n: install_node(n, "next") for n in ("a", "b", "c")}
    A.wait("a reaches b", lambda: A.pings("a", "b", 1), 60, 1)
    wait_direct("a", "b", 90)
    both_ways("a", "b")
    return {"appliance": got, "clients": vers, "back_after_seconds": secs, **kept}


@step("health checks: NEXT clients run the newer kinds and report them")
def newer_checks_new_clients():
    if not newer_kinds():
        return {"not_applicable": f"NEXT is {deb('controller', 'next')[1]}; the newer kinds start in 0.0.4"}
    api = ctx["api"]
    kinds = {
        "lab-secure-boot": {"kind": "secure_boot"},
        "lab-tpm": {"kind": "tpm"},
        "lab-screen-lock": {"kind": "screen_lock", "max_idle_minutes": 15},
        "lab-domain": {"kind": "domain"},
    }
    for name, spec in kinds.items():
        api.ok("POST", "/api/posture-checks", {"name": name, "platforms": ["linux"], "required": False, "spec": spec})
    def reported():
        got = {r["name"]: r for r in (device("a").get("posture") or [])}
        return got if all(n in got for n in kinds) else None
    try:
        A.wait("a reports the newer checks", reported, 90, 2)
        got = reported()
    finally:
        for name in kinds:
            api.ok("DELETE", f"/api/posture-checks/{name}")
    # the lab client is a container: what it finds is recorded, not judged
    return {"client": node_version("a"), "results": {n: f"{'pass' if r['ok'] else 'fail'}: {r['detail']}" for n, r in got.items()}}


def main():
    if not (BASE_DIR and NEXT_DIR):
        sys.exit("set ZT_BASE_DIR and ZT_NEXT_DIR")
    os.makedirs(A.OUT, exist_ok=True)
    A.log_f = open(os.path.join(A.OUT, "run.log"), "w")
    only = sys.argv[1:]
    first = [A.check_appliance, A.mfa, A.policy_setup, A.enrol_all, A.direct]
    ours = [baseline, upgrade_appliance, old_clients_new_controller, newer_checks_old_clients, mixed_clients,
            tls_relay_no_udp, https_only, dead_relay_connection, rollback_appliance, rollback_client, forward_again,
            newer_checks_new_clients]
    # the regular acceptance on the upgraded appliance (upgrade is ours)
    after = [A.check_appliance, A.rbac, A.policy_setup, A.enrol_all, A.direct, A.default_deny, A.isolation,
             A.time_limit, A.posture, A.relay, A.roam, A.revoke, A.reenrol, A.backup_restore]
    if only:
        A.check_appliance()
        A.mfa()
        A.discover()
        seq = [s for s in ours + after if s.__name__ in only]
    else:
        seq = first + ours + after
    for s in seq:
        r = s()
        if r["result"] != "PASS" and s in first + ours[:2]:
            break  # later steps depend on these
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
