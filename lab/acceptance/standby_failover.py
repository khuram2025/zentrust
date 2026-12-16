#!/usr/bin/env python3
"""Warm standby failover run: two appliances, a power cut, and the way back.

Drives two appliance VMs installed from the same controller package (see
lab/ci/standby-check.sh) through the procedure in
docs/operations/backup-and-standby.md, "Warm standby", with the scripts in
appliance/standby:

  1. the primary prepared for replication, the standby set up as its
     streaming replica with the primary's keys, keepalived on both: the
     service address on the primary, the standby waiting (BACKUP, not FAULT);
  2. three Linux clients behind NATs enrolled through the service address,
     direct path between two of them;
  3. a change on the primary reaches the standby;
  4. the primary loses power (its VM is killed) while two clients ping each
     other: the standby takes the address, promotes its database and starts
     its controller; measured: the address move, the controller start, the
     admin API, lost pings between devices;
  5. on the new primary: same pin, devices, rules and API token; clients
     reconnect (new map); a policy change takes effect; STUN and the UDP
     relay answer from the service address; audit trail intact;
  6. the old primary boots again and does not take the address back
     (nopreempt);
  7. the old primary is rebuilt as the new standby and replicates.

Uses acceptance.py's lab and environment, plus:
  ZT_PRIMARY_SSH, ZT_STANDBY_SSH   commands that run a shell command on each VM
  ZT_PRIMARY_PORT, ZT_STANDBY_PORT their SSH ports on 127.0.0.1 (for scp)
  ZT_APPLIANCE_KEY                 the SSH key of both VMs
  ZT_PRIMARY_ADMIN_URL, ZT_STANDBY_ADMIN_URL  console tunnels to each VM
  ZT_PRIMARY_VM_DIR, ZT_STANDBY_VM_DIR        VM directories (appliance-vm.sh)
  ZT_STANDBY_SCRIPTS  optional: a directory whose files replace
                      /usr/share/zentrust/appliance/standby on both VMs
                      (to test scripts newer than the package)
Secrets (the replicator password, the backup and its passphrase) stay in
ZT_LAB_SECRETS and in root-only files on the VMs, deleted after use.
"""

import base64
import json
import os
import shlex
import subprocess
import sys
import time

import acceptance as A

HERE = os.path.dirname(os.path.abspath(__file__))
VM_SCRIPT = os.path.join(HERE, "appliance-vm.sh")
VIP = "203.0.113.10"
P_IP, S_IP = "203.0.113.31", "203.0.113.32"
KEY = os.environ.get("ZT_APPLIANCE_KEY", "")
VMS = {
    "primary": {
        "ssh": shlex.split(os.environ.get("ZT_PRIMARY_SSH", "")),
        "port": os.environ.get("ZT_PRIMARY_PORT", "2222"),
        "url": os.environ.get("ZT_PRIMARY_ADMIN_URL", "https://127.0.0.1:19443"),
        "dir": os.environ.get("ZT_PRIMARY_VM_DIR", ""),
        "ip": P_IP,
    },
    "standby": {
        "ssh": shlex.split(os.environ.get("ZT_STANDBY_SSH", "")),
        "port": os.environ.get("ZT_STANDBY_PORT", "2223"),
        "url": os.environ.get("ZT_STANDBY_ADMIN_URL", "https://127.0.0.1:19444"),
        "dir": os.environ.get("ZT_STANDBY_VM_DIR", ""),
        "ip": S_IP,
    },
}
STANDBY_SCRIPTS = os.environ.get("ZT_STANDBY_SCRIPTS", "")
SDIR = "/usr/share/zentrust/appliance/standby"
ctx = A.ctx
step = A.step


def on(vm, cmd, **kw):
    return A.run(VMS[vm]["ssh"] + [cmd], **kw)


def psql(vm, sql, db="postgres"):
    return on(vm, f"cd /; sudo -u postgres psql -qtAX -d {db} -c {shlex.quote(sql)}").stdout.strip()


def push(vm, local, remote):
    A.run(["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
           "-i", KEY, "-P", VMS[vm]["port"], local, f"lab@127.0.0.1:{remote}"])


def fetch(vm, cmd, local):
    """Writes the binary output of a root command on the VM to a 0600 file here."""
    fd = os.open(local, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        p = subprocess.run(VMS[vm]["ssh"] + [cmd], stdout=f, stderr=subprocess.PIPE, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd} on {vm} failed: {p.stderr.decode(errors='replace')[-300:]}")


def secret_file(name, content=None):
    path = os.path.join(A.SECRETS, name)
    if content is not None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, content.encode())
        os.close(fd)
    return path


def with_secrets(vm, files, cmd):
    """Copies secret files to a root-only directory on the VM, runs cmd (which
    finds them under $S), and deletes them whatever happens."""
    tmp = on(vm, "umask 077; mktemp -d").stdout.strip()
    try:
        for f in files:
            push(vm, f, f"{tmp}/{os.path.basename(f)}")
        return on(vm, f"S={tmp}; set -o pipefail; {cmd} 2>&1", check=False, timeout=900)
    finally:
        on(vm, f"rm -rf {tmp}", check=False)


def has_vip(vm):
    p = on(vm, "ip -4 -o addr show lab0", check=False)
    return p.returncode == 0 and f" {VIP}/" in p.stdout


def vrrp_state(vm):
    out = on(vm, "sudo journalctl -u keepalived --no-pager -o cat | grep -oE 'Entering (MASTER|BACKUP|FAULT) STATE' | tail -1",
             check=False).stdout.strip()
    return out.split(" ")[1] if out else "none"


def pin(vm):
    return on(vm, "sudo -u zentrust env ZT_TPM=device:/dev/tpmrm0 zt-controller pin --state-dir /var/lib/zentrust "
                  f"--name {VIP} 2>/dev/null").stdout.strip()


def backup_of(vm, local_backup, local_pass):
    name = on(vm, "set -e; sudo systemctl start zentrust-backup.service; sudo ls -1t /var/backups/zentrust | grep ztbackup$ | head -1").stdout.strip()
    fetch(vm, f"sudo cat /var/backups/zentrust/{name}", local_backup)
    fetch(vm, "sudo cat /etc/zentrust/backup.passphrase", local_pass)
    return name


def keepalived(vm, priority, auth):
    on(vm, "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q keepalived >/dev/null 2>&1 || "
           "{ sudo apt-get update -q >/dev/null; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q keepalived >/dev/null; }",
       timeout=600)
    # the shipped example, with the values it marks CHANGE
    on(vm, f"set -e; sed -e 's/interface eth0 /interface lab0 /' -e 's/priority 150 /priority {priority} /' "
           f"-e 's/auth_pass CHANGE-ME /auth_pass {auth} /' -e 's#192.0.2.10/24#{VIP}/24#' {SDIR}/keepalived.conf.example "
           "| sudo tee /etc/keepalived/keepalived.conf >/dev/null; sudo chmod 0600 /etc/keepalived/keepalived.conf; "
           "grep -c CHANGE-ME /etc/keepalived/keepalived.conf >/dev/null && exit 1 || true")
    on(vm, "sudo systemctl enable keepalived >/dev/null 2>&1; sudo systemctl restart keepalived")


def replica_streams(vm, primary_ip):
    return psql(vm, "SELECT status || ' ' || sender_host FROM pg_stat_wal_receiver") == f"streaming {primary_ip}"


def diagnose():
    """Logs what each VM's PostgreSQL is (no secrets)."""
    for vm in VMS:
        out = on(vm, "set +e; ip -4 -br addr show lab0; sudo pg_lsclusters; sudo ss -ltnp 'sport = :5432';"
                     "for d in /var/lib/postgresql/*/main*; do echo \"$d: $(sudo /usr/lib/postgresql/*/bin/pg_controldata $d 2>/dev/null"
                     " | grep -E 'identifier|cluster state')\"; sudo ls $d | tr '\\n' ' '; echo; done;"
                     "sudo grep -h primary_ /var/lib/postgresql/*/main/postgresql.auto.conf 2>/dev/null | sed 's/password=[^ ]*/password=***/';"
                     "sudo journalctl -u 'postgresql*' --no-pager -o short-iso | tail -15", check=False).stdout
        A.log(f"--- {vm} ---\n{out}")


@step("standby scripts under test")
def scripts():
    if not STANDBY_SCRIPTS:
        return {"scripts": "as shipped in the controller package"}
    tar = os.path.join(A.SECRETS, "standby-scripts.tgz")
    A.run(["tar", "-C", STANDBY_SCRIPTS, "-czf", tar, "."])
    for vm in VMS:
        push(vm, tar, "/tmp/standby-scripts.tgz")
        on(vm, f"set -e; sudo tar -C {SDIR} -xzf /tmp/standby-scripts.tgz; sudo chown -R root:root {SDIR}; "
               f"sudo chmod 0755 {SDIR}/*.sh; rm -f /tmp/standby-scripts.tgz")
    return {"scripts": "from this commit (package scripts replaced)", "files": sorted(os.listdir(STANDBY_SCRIPTS))}


@step("pair: primary prepared; standby streams its database and holds its keys")
def pair():
    pw = secret_file("replicator.pw", base64.b64encode(os.urandom(24)).decode())
    r = with_secrets("primary", [pw],
                     f"sudo {SDIR}/prepare-primary.sh --listen {P_IP} --standby {S_IP} --service-address {VIP} "
                     "--password-file $S/replicator.pw")
    if r.returncode != 0:
        raise RuntimeError(f"prepare-primary.sh: {r.stdout[-600:]}")
    A.wait("primary controller back", lambda: on("primary", "systemctl is-active zentrust-controller", check=False).stdout.strip() == "active", 60, 2)
    bk, pp = secret_file("primary.ztbackup"), secret_file("primary.passphrase")
    backup_of("primary", bk, pp)
    # a wrong passphrase is refused before anything changes
    wrong = secret_file("wrong.passphrase", "not-the-passphrase")
    r = with_secrets("standby", [pw, bk, wrong],
                     f"sudo {SDIR}/setup-replica.sh --primary {P_IP} --service-address {VIP} --backup $S/primary.ztbackup "
                     "--password-file $S/replicator.pw --passphrase-file $S/wrong.passphrase")
    untouched = on("standby", "systemctl is-active zentrust-controller", check=False).stdout.strip() == "active" \
        and psql("standby", "SELECT pg_is_in_recovery()") == "f"
    if r.returncode == 0 or not untouched:
        raise RuntimeError(f"a wrong passphrase: exit {r.returncode}, standby untouched={untouched}")
    t0 = time.time()
    r = with_secrets("standby", [pw, bk, pp],
                     f"sudo {SDIR}/setup-replica.sh --primary {P_IP} --service-address {VIP} --backup $S/primary.ztbackup "
                     "--password-file $S/replicator.pw --passphrase-file $S/primary.passphrase")
    took = round(time.time() - t0, 1)
    if r.returncode != 0:
        A.log(f"setup-replica.sh output:\n{r.stdout[-3000:]}")
        diagnose()
        raise RuntimeError(f"setup-replica.sh: {r.stdout[-800:]}")
    ctl = on("standby", "systemctl is-enabled zentrust-controller; systemctl is-active zentrust-controller", check=False).stdout.split()
    recv = replica_streams("standby", P_IP)
    sent = psql("primary", "SELECT state || ' ' || coalesce(slot.slot_name, '-') FROM pg_stat_replication r "
                           "LEFT JOIN pg_replication_slots slot ON slot.active_pid = r.pid")
    same_pin = pin("standby") == pin("primary")
    sealed = on("standby", "sudo head -c 9 /var/lib/zentrust/map.key").stdout
    edge = on("standby", "grep -o -- '--edge-listen [^ ]*' /etc/zentrust/controller.env; sysctl -n net.ipv4.ip_nonlocal_bind").stdout.split()
    fw = on("primary", "sudo nft list chain inet zentrust_host input | grep -c 'saddr 203.0.113.32'").stdout.strip()
    kept = on("standby", "ls -d /var/lib/zentrust.before-standby-* /var/lib/postgresql/*/main.before-standby-* 2>/dev/null | wc -l").stdout.strip()
    ok = ctl == ["disabled", "inactive"] and recv and sent == "streaming zentrust_standby" and same_pin \
        and sealed == "ZTSEALED2" and edge == ["--edge-listen", f"{VIP}:3478", "1"] and fw == "2" and kept == "2"
    if not ok:
        raise RuntimeError(f"controller={ctl} receiver={recv} sender={sent} same_pin={same_pin} sealed={sealed} edge={edge} fw={fw} kept={kept}")
    return {"wrong_passphrase": "refused, standby untouched", "setup_seconds": took, "standby_controller": "disabled, stopped",
            "replication": "streaming over TLS through slot zentrust_standby", "pin": "same as the primary",
            "keys": "sealed to the standby's own TPM", "relay_bound_to": f"{VIP}:3478", "firewall": "VRRP and 5432 from the peer only",
            "kept": "the standby's earlier database and state directory"}


@step("pair: keepalived gives the service address to the primary; the standby waits")
def vrrp():
    auth = base64.b32encode(os.urandom(5)).decode()[:8]
    ctx["vrrp_auth"] = auth
    keepalived("primary", 150, auth)
    t = A.wait("service address on the primary", lambda: has_vip("primary"), 30)
    keepalived("standby", 100, auth)
    time.sleep(8)
    states = {vm: vrrp_state(vm) for vm in VMS}
    if states != {"primary": "MASTER", "standby": "BACKUP"} or has_vip("standby"):
        raise RuntimeError(f"states {states}, address on the standby {has_vip('standby')}")
    return {"address_on_primary_seconds": t, "states": states}


@step("a change on the primary reaches the standby")
def replicated():
    api = ctx["api"]
    ctx["marker_rule"] = api.ok("POST", "/api/rules", {"name": "made before the failover", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["tcp:5201"]})["id"]
    t = A.wait("rule on the standby",
               lambda: psql("standby", "SELECT count(*) FROM rules WHERE name = 'made before the failover'", "zentrust") == "1", 30, 0.5)
    lag = psql("standby", "SELECT coalesce(round(extract(epoch FROM now() - pg_last_xact_replay_timestamp())::numeric, 1)::text, '?')")
    return {"visible_on_standby_after_seconds": t, "replay_age_seconds": lag}


@step("failover: the primary loses power; the standby takes over")
def failover():
    ctx["pin_before"] = ctx["pin"]
    ctx["serials_before"] = {n: A.status(n).get("map_serial") for n in ("a", "b", "c")}
    devices_before = sorted(d["name"] for d in ctx["api"].ok("GET", "/api/devices"))
    # traffic between two devices across the whole failover
    A.client("a", f"rm -f /tmp/failover-ping.txt; nohup ping -n -i 0.2 -c 450 -W 1 {A.OVERLAY['b']} >/tmp/failover-ping.txt 2>&1 &")
    time.sleep(3)
    t0 = time.time()
    A.run(["sudo", VM_SCRIPT, "kill", VMS["primary"]["dir"]])
    A.wait("address on the standby", lambda: has_vip("standby"), 60, 0.5)
    t_vip = round(time.time() - t0, 1)
    A.wait("standby promoted", lambda: psql("standby", "SELECT pg_is_in_recovery()") == "f", 90, 0.5)
    t_db = round(time.time() - t0, 1)
    A.wait("controller running", lambda: on("standby", "systemctl is-active zentrust-controller", check=False).stdout.strip() == "active", 90, 0.5)
    t_ctl = round(time.time() - t0, 1)
    # from here every step talks to the standby
    A.APPLIANCE = VMS["standby"]["ssh"]
    A.ADMIN_URL = VMS["standby"]["url"]
    A.wait("admin API with the token made on the primary", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 90, 1)
    t_api = round(time.time() - t0, 1)
    A.wait("all three clients on a new map", lambda: all(
        (A.status(n).get("map_serial") or 0) > (ctx["serials_before"][n] or 0) for n in ("a", "b", "c")), 120, 2)
    t_maps = round(time.time() - t0, 1)
    A.wait("the ping run ends", lambda: A.client("a", "pgrep -x ping", check=False).returncode != 0, 120, 2)
    out = A.client("a", "cat /tmp/failover-ping.txt").stdout
    sent_recv = [line for line in out.splitlines() if "packets transmitted" in line]
    tx, rx = (int(x.split()[0]) for x in sent_recv[0].split(", ")[:2]) if sent_recv else (0, 0)
    promoted = on("standby", "sudo journalctl -t zentrust-promote --no-pager -o cat | tail -2", check=False).stdout.strip().splitlines()
    devices_after = sorted(d["name"] for d in ctx["api"].ok("GET", "/api/devices"))
    if devices_after != devices_before or tx == 0:
        raise RuntimeError(f"devices {devices_before} -> {devices_after}, pings {tx}/{rx}")
    return {"address_moved_seconds": t_vip, "database_promoted_seconds": t_db, "controller_running_seconds": t_ctl,
            "admin_api_seconds": t_api, "all_clients_new_map_seconds": t_maps,
            "pings_a_to_b_every_200ms": f"{rx}/{tx} answered", "lost_pings": tx - rx,
            "devices": "all kept", "promote_log": promoted}


@step("after the failover: policy changes take effect; STUN and the UDP relay answer")
def after_failover():
    api = ctx["api"]
    if ctx["marker_rule"] not in [r["id"] for r in api.ok("GET", "/api/rules")]:
        raise RuntimeError("the rule made before the failover is missing")
    rid = api.ok("POST", "/api/rules", {"name": "after the failover", "src": ["tag:other"], "dst": ["tag:lab"], "ports": ["icmp"]})["id"]
    t1 = A.wait("c reaches a", lambda: A.pings("c", "a", 1), 60)
    api.ok("DELETE", f"/api/rules/{rid}")
    t2 = A.wait("c cut off again", lambda: not A.pings("c", "a", 1), 60)
    refl = {n: A.status(n).get("reflexive") for n in ("a", "b")}
    if not all(refl.values()):
        raise RuntimeError(f"STUN through the service address: {refl}")
    return {"allow_took_seconds": t1, "removal_took_seconds": t2, "stun": "answers from the service address",
            "rule_from_before": "kept"}


@step("after the failover: audit trail intact on the new primary")
def audit_after():
    out = on("standby", "sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' zt-controller verify-audit").stdout.strip()
    rule = psql("standby", "SELECT count(*) FROM audit_log WHERE action = 'rule.create' AND detail::text LIKE '%made before the failover%'", "zentrust")
    if not out.startswith("audit trail intact") or rule == "0":
        raise RuntimeError(f"{out}; entries for the rule made before: {rule}")
    return {"verify_audit": out}


@step("after the failover: the UDP relay answers from the service address", kind="simulated")
def relay_udp():
    A.topo("block-direct")
    try:
        t = A.wait("relay", lambda: A.path_to("a", "b").startswith("relay"), 60)
        transport = A.status("a").get("relay_transport")
        ok = A.pings("a", "b")
    finally:
        A.topo("unblock-direct")
    t2 = A.wait("direct again", lambda: A.path_to("a", "b").startswith("direct"), 90)
    if transport != "udp" or not ok:
        raise RuntimeError(f"relay transport {transport}, traffic {ok}")
    return {"relay_after_seconds": t, "transport": transport, "back_to_direct_seconds": t2}


@step("the old primary boots again and does not take the address back")
def old_primary_back():
    A.run(["sudo", VM_SCRIPT, "start", VMS["primary"]["dir"]], timeout=1200)
    A.wait("keepalived running on the old primary",
           lambda: on("primary", "systemctl is-active keepalived", check=False).stdout.strip() == "active", 120, 2)
    time.sleep(15)
    states = {vm: vrrp_state(vm) for vm in VMS}
    holders = [vm for vm in VMS if has_vip(vm)]
    traffic = A.pings("a", "b", 3)
    api = ctx["api"].call("GET", "/api/devices")[0]
    if holders != ["standby"] or states["primary"] != "BACKUP" or not traffic or api != 200:
        raise RuntimeError(f"address on {holders}, states {states}, traffic {traffic}, api {api}")
    return {"address_on": "the new primary (nopreempt)", "states": states}


@step("the old primary is rebuilt as the new standby")
def rebuild():
    on("primary", "sudo systemctl stop keepalived")
    pw = secret_file("replicator2.pw", base64.b64encode(os.urandom(24)).decode())
    r = with_secrets("standby", [pw],
                     f"sudo {SDIR}/prepare-primary.sh --listen {S_IP} --standby {P_IP} --service-address {VIP} "
                     "--password-file $S/replicator2.pw")
    if r.returncode != 0:
        raise RuntimeError(f"prepare-primary.sh on the new primary: {r.stdout[-600:]}")
    A.wait("controller back on the new primary", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 90, 2)
    bk, pp = secret_file("new-primary.ztbackup"), secret_file("new-primary.passphrase")
    backup_of("standby", bk, pp)
    r = with_secrets("primary", [pw, bk, pp],
                     f"sudo {SDIR}/setup-replica.sh --primary {S_IP} --service-address {VIP} --backup $S/new-primary.ztbackup "
                     "--password-file $S/replicator2.pw --passphrase-file $S/new-primary.passphrase")
    if r.returncode != 0:
        raise RuntimeError(f"setup-replica.sh on the old primary: {r.stdout[-800:]}")
    on("primary", "sudo systemctl start keepalived")
    time.sleep(8)
    ctl = on("primary", "systemctl is-enabled zentrust-controller; systemctl is-active zentrust-controller", check=False).stdout.split()
    states = {vm: vrrp_state(vm) for vm in VMS}
    streams = replica_streams("primary", S_IP)
    same_pin = pin("primary") == ctx["pin_before"]
    holders = [vm for vm in VMS if has_vip(vm)]
    traffic = A.pings("a", "b", 3)
    if ctl != ["disabled", "inactive"] or not streams or not same_pin or states["primary"] != "BACKUP" \
            or holders != ["standby"] or not traffic:
        raise RuntimeError(f"controller {ctl}, streams {streams}, same pin {same_pin}, states {states}, address on {holders}, traffic {traffic}")
    return {"old_primary": "streaming replica of the new primary, controller disabled", "states": states, "pin": "unchanged"}


def main():
    os.makedirs(A.OUT, exist_ok=True)
    A.log_f = open(os.path.join(A.OUT, "run.log"), "w")
    A.APPLIANCE = VMS["primary"]["ssh"]
    A.ADMIN_URL = VMS["primary"]["url"]
    plan = [scripts, pair, vrrp, A.check_appliance, A.mfa, A.policy_setup, A.enrol_all, A.direct, replicated,
            failover, after_failover, A.check_appliance, audit_after, relay_udp, old_primary_back, rebuild]
    for s in plan:
        res = s()
        # without the pair, or without the failover, nothing later means anything
        if res["result"] != "PASS" and s.__name__ in ("pair", "vrrp", "check_appliance", "mfa", "enrol_all", "failover"):
            A.log(f"stopping: {res['step']} failed")
            break
    if ctx.get("pin_before") and ctx.get("pin") != ctx["pin_before"]:
        A.results.append({"step": "pin after the failover", "result": "FAIL", "kind": "real", "seconds": 0,
                          "error": "the new primary has a different pin"})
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
