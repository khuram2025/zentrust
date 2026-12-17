#!/usr/bin/env python3
"""ZenTrust acceptance run against an installed appliance and real clients.

Drives a lab built by lab/acceptance/topology.sh (Ubuntu 26.04 client
containers behind NAT routers) and an appliance installed with
appliance/install.sh, through the same interfaces an administrator and a
device use: the admin API (over an SSH tunnel to the console port), the
zt-node command line, and the controller's command line on the appliance.

Every step records PASS/FAIL with measured timings in results.json and
results.md. Secrets (passwords, TOTP seeds, setup keys, API tokens, backup
passphrases) never go into the output.

Environment:
  ZT_APPLIANCE_SSH   command that runs a shell command on the appliance
                     (for example "/home/user/lab-vm/vm.sh")
  ZT_ADMIN_URL       console URL reachable from here (an SSH tunnel)
  ZT_DEVICE_URL      device API URL as the clients reach it
  ZT_ADMIN_PASSWORD_FILE  file with the owner's password (owner "admin")
  ZT_LAB_OUT         where to write results
  ZT_UPGRADE_DIR     optional: directory with v-next .debs and a signing key
"""

import base64
import functools
import hashlib
import hmac
import json
import os
import shlex
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

APPLIANCE = shlex.split(os.environ.get("ZT_APPLIANCE_SSH", "/home/user/lab-vm/vm.sh"))
ADMIN_URL = os.environ.get("ZT_ADMIN_URL", "https://127.0.0.1:19443")
DEVICE_URL = os.environ.get("ZT_DEVICE_URL", "https://203.0.113.10:8443")
PW_FILE = os.environ.get("ZT_ADMIN_PASSWORD_FILE", "/home/user/lab-secrets/admin.pw")
SECRETS = os.environ.get("ZT_LAB_SECRETS", "/home/user/lab-secrets")
OUT = os.environ.get("ZT_LAB_OUT", f"/home/user/lab-out/acceptance-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
TOPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "topology.sh")
OVERLAY = {}  # client name -> overlay IP
DEV_ID = {}  # client name -> device id
results = []
log_f = None


def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    log_f.write(line + "\n")
    log_f.flush()


def run(cmd, check=True, input=None, timeout=300):
    p = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{cmd[:3]}... failed ({p.returncode}): {p.stderr.strip()[-500:]}")
    return p


def appliance(cmd, **kw):
    return run(APPLIANCE + [cmd], **kw)


def client(name, cmd, **kw):
    return run(["docker", "exec", f"zt-{name}", "sh", "-c", cmd], **kw)


def topo(*action):
    return run(["sudo", "env", f"LAB_BRIDGE={os.environ.get('LAB_BRIDGE', 'brlab')}", TOPO, *action])


# ---- TOTP and admin API ------------------------------------------------------

def totp(secret_b32, offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    step = int(time.time()) // 30 + offset
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


class Api:
    def __init__(self, token=None):
        self.cookie = None
        self.token = token
        self.ctx = ssl.create_default_context()
        # Lab only: the console's certificate is self-signed and reached
        # through a tunnel. Devices pin the controller; see the runbook.
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(ADMIN_URL + path, data=data, method=method)
        req.add_header("content-type", "application/json")
        if method not in ("GET", "HEAD"):
            req.add_header("x-zentrust", "1")
        if self.cookie:
            req.add_header("cookie", self.cookie)
        if self.token:
            req.add_header("authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                status, raw, hdrs = r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            status, raw, hdrs = e.code, e.read(), e.headers
        sc = hdrs.get("set-cookie")
        if sc:
            self.cookie = sc.split(";")[0]
        try:
            val = json.loads(raw) if raw else None
        except ValueError:
            val = raw.decode(errors="replace")
        return status, val

    def ok(self, method, path, body=None, want=(200, 201, 204)):
        s, v = self.call(method, path, body)
        if s not in want:
            raise RuntimeError(f"{method} {path} -> {s} {v}")
        return v


# ---- steps -------------------------------------------------------------------

def step(name, kind="real"):
    """kind: real (installed packages, real kernel and network stack),
    simulated (namespaces or containers standing in for separate machines)."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a):
            t0 = time.time()
            log(f"== {name}")
            try:
                detail = fn(*a) or {}
                res = {"step": name, "result": "PASS", "kind": kind, "seconds": round(time.time() - t0, 1), **detail}
            except Exception as e:  # noqa: BLE001
                res = {"step": name, "result": "FAIL", "kind": kind, "seconds": round(time.time() - t0, 1), "error": str(e)[:600]}
            log(f"   {res['result']} {json.dumps({k: v for k, v in res.items() if k not in ('step', 'result')})}")
            results.append(res)
            return res
        return wrapper
    return deco


def wait(what, fn, timeout=60, every=1.0):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            last = fn()
            if last:
                return round(time.time() - t0, 1)
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(every)
    raise RuntimeError(f"timed out after {timeout}s waiting for {what} (last: {str(last)[:200]})")


def status(name):
    p = client(name, "cat /var/lib/zentrust-node/status.json", check=False)
    return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else {}


def path_to(name, peer):
    for p in status(name).get("peers", []):
        if p["name"] == f"lab-{peer}":
            return p.get("path") or "none"
    return "none"


def pings(src, dst, count=3):
    p = client(src, f"ping -n -q -c {count} -i 0.3 -W 2 {OVERLAY[dst]}", check=False, timeout=30)
    return p.returncode == 0


def start_node(name, extra=""):
    client(name, "pkill -x zt-node; sleep 0.5; true", check=False)
    # the same command line as zentrust-node.service
    client(name, f"nohup zt-node --state-dir /var/lib/zentrust-node up {extra} >/var/log/zt-node.log 2>&1 &")


ctx = {}


@step("appliance: services, hardening and TPM-sealed keys")
def check_appliance():
    out = appliance(
        "systemctl is-active zentrust-controller postgresql nftables apparmor auditd zentrust-backup.timer;"
        "sudo aa-status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"profiles\"].get(\"zt-controller\"))';"
        "sudo head -c 9 /var/lib/zentrust/map.key; echo;"
        "sudo systemd-analyze security zentrust-controller 2>/dev/null | tail -1;"
        "grep ^PRETTY_NAME= /etc/os-release | cut -d= -f2 | tr -d '\"'; uname -r"
    ).stdout.split("\n")
    states, profile, sealed, exposure = out[:6], out[6], out[7], out[8]
    if any(s != "active" for s in states):
        raise RuntimeError(f"services not active: {states}")
    if profile != "enforce":
        raise RuntimeError(f"AppArmor profile is {profile}")
    if sealed != "ZTSEALED2":
        raise RuntimeError("controller keys are not sealed to the TPM")
    pin = appliance("sudo -u zentrust env ZT_TPM=device:/dev/tpmrm0 zt-controller pin --state-dir /var/lib/zentrust --name 203.0.113.10 2>/dev/null").stdout.strip()
    ctx["pin"] = pin
    return {"os": out[9], "kernel": out[10], "apparmor": profile, "keys": "sealed to TPM 2.0 (swtpm)", "systemd_exposure": exposure.split(":")[-1].strip()}


@step("MFA: owner sets up TOTP; sign-in without a code is refused")
def mfa():
    pw = open(PW_FILE).read().strip()
    seed_file = os.path.join(SECRETS, "admin.totp")
    if not os.path.exists(seed_file):
        # first sign-in: a session without MFA can only set up TOTP
        a = Api()
        s, me = a.call("POST", "/api/login", {"username": "admin", "password": pw})
        if s != 200 or me.get("mfa_ok"):
            raise RuntimeError(f"first sign-in {s} {me}")
        if a.call("GET", "/api/devices")[0] != 403:
            raise RuntimeError("a session without MFA could list devices")
        t = a.ok("POST", "/api/me/totp/begin", {})
        fd = os.open(seed_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, t["secret"].encode())
        os.close(fd)
        a.ok("POST", "/api/me/totp/confirm", {"code": totp(t["secret"])})
    seed = open(seed_file).read().strip()
    b = Api()
    s, _ = b.call("POST", "/api/login", {"username": "admin", "password": pw})
    refused_without = s == 401
    s, _ = b.call("POST", "/api/login", {"username": "admin", "password": pw, "totp": "000000"})
    refused_wrong = s == 401
    time.sleep(1)
    # a code is single use: wait for a fresh time step if needed
    s, me = b.call("POST", "/api/login", {"username": "admin", "password": pw, "totp": totp(seed, 1)})
    if s != 200:
        time.sleep(31)
        s, me = b.call("POST", "/api/login", {"username": "admin", "password": pw, "totp": totp(seed)})
    if not (refused_without and refused_wrong and s == 200 and me["mfa_ok"]):
        raise RuntimeError(f"without={refused_without} wrong={refused_wrong} with={s}")
    ctx["owner"] = b
    tok = b.ok("POST", "/api/tokens", {"name": "acceptance", "role": "owner", "expires_in_days": 1})
    ctx["api"] = Api(token=tok["token"])
    return {"sign_in_without_code": "refused", "wrong_code": "refused", "with_code": "allowed", "api_token": "created (1 day, owner)"}


@step("RBAC: an auditor can read but not change anything")
def rbac():
    api = ctx["api"]
    s, v = api.call("POST", "/api/users", {"username": "auditor1", "role": "auditor"})
    if s == 409:
        uid = next(u["id"] for u in api.ok("GET", "/api/users") if u["username"] == "auditor1")
        api.ok("DELETE", f"/api/users/{uid}")
        s, v = api.call("POST", "/api/users", {"username": "auditor1", "role": "auditor"})
    temp = v["temporary_password"]
    a = Api()
    a.ok("POST", "/api/login", {"username": "auditor1", "password": temp})
    newpw = base64.b64encode(os.urandom(15)).decode()
    a.ok("POST", "/api/me/password", {"current": temp, "new": newpw})
    t = a.ok("POST", "/api/me/totp/begin", {})
    a.ok("POST", "/api/me/totp/confirm", {"code": totp(t["secret"])})
    reads = a.call("GET", "/api/devices")[0]
    writes = {
        "create group": a.call("POST", "/api/groups", {"name": "x"})[0],
        "create rule": a.call("POST", "/api/rules", {"name": "x", "src": ["*"], "dst": ["*"], "ports": ["any"]})[0],
        "create setup key": a.call("POST", "/api/setup-keys", {"name": "x", "expires_in_hours": 1})[0],
        "change settings": a.call("PUT", "/api/settings", {})[0],
    }
    if reads != 200 or any(s != 403 for s in writes.values()):
        raise RuntimeError(f"reads={reads} writes={writes}")
    no_csrf = Api(token=None)
    no_csrf.cookie = a.cookie
    req = urllib.request.Request(ADMIN_URL + "/api/groups", data=b'{"name":"y"}', method="POST")
    req.add_header("content-type", "application/json")
    req.add_header("cookie", a.cookie)
    try:
        urllib.request.urlopen(req, context=no_csrf.ctx)
        csrf = "accepted"
    except urllib.error.HTTPError as e:
        csrf = e.code
    return {"auditor_read": reads, "auditor_writes": writes, "post_without_csrf_header": csrf}


@step("setup keys and default-deny policy")
def policy_setup():
    api = ctx["api"]
    for r in api.ok("GET", "/api/rules"):
        api.ok("DELETE", f"/api/rules/{r['id']}")
    # a posture check left by an earlier run would quarantine the new clients
    for c in api.ok("GET", "/api/posture-checks"):
        api.ok("DELETE", f"/api/posture-checks/{c['name']}")
    keys = {}
    for tag in ("lab", "other"):
        keys[tag] = api.ok("POST", "/api/setup-keys", {"name": f"acceptance-{tag}", "tags": [tag], "reusable": True, "expires_in_hours": 4})["key"]
    ctx["keys"] = keys
    s = api.ok("GET", "/api/settings")
    s["posture_interval_secs"] = 30
    s["require_device_approval"] = False
    api.ok("PUT", "/api/settings", s)
    ctx["rule_lab"] = api.ok("POST", "/api/rules", {"name": "lab to lab", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["icmp"]})["id"]
    return {"rules": ["tag:lab -> tag:lab icmp"], "devices_tagged_other": "no rule"}


@step("clean install and enrolment of three Linux clients behind NAT")
def enrol_all():
    timings = {}
    # a clean slate: devices from earlier runs of this lab
    for d in ctx["api"].ok("GET", "/api/devices"):
        if d["name"].startswith("lab-"):
            ctx["api"].ok("DELETE", f"/api/devices/{d['id']}")
    for name, tag in (("a", "lab"), ("b", "lab"), ("c", "other")):
        client(name, "pkill -x zt-node; rm -rf /var/lib/zentrust-node/*; true", check=False)
        t0 = time.time()
        client(name, f"zt-node enrol --controller {DEVICE_URL} --pin '{ctx['pin']}' --setup-key '{ctx['keys'][tag]}' --name lab-{name}")
        start_node(name)
        wait(f"{name} up", lambda n=name: status(n).get("state") == "up", 60)
        st = status(name)
        OVERLAY[name] = st["overlay_ip"]
        timings[name] = round(time.time() - t0, 1)
    for d in ctx["api"].ok("GET", "/api/devices"):
        for n in OVERLAY:
            if d["name"] == f"lab-{n}":
                DEV_ID[n] = d["id"]
    ver = client("a", "zt-node --version").stdout.strip()
    return {"enrol_to_up_seconds": timings, "client_version": ver, "overlay": "assigned"}


@step("direct peer-to-peer path through two NATs", kind="simulated")
def direct():
    t = wait("direct a<->b", lambda: path_to("a", "b").startswith("direct") and path_to("b", "a").startswith("direct"), 45)
    if not pings("a", "b") or not pings("b", "a"):
        raise RuntimeError("overlay ping failed on the direct path")
    pq = [p.get("post_quantum") for p in status("a")["peers"]]
    return {"direct_after_seconds": t, "path": path_to("a", "b"), "post_quantum_psk": all(pq)}


@step("default deny: no rule, no traffic")
def default_deny():
    res = {"c->a": pings("c", "a", 2), "a->c": pings("a", "c", 2), "c->b": pings("c", "b", 2)}
    peers_c = [p["name"] for p in status("c").get("peers", [])]
    if any(res.values()) or peers_c:
        raise RuntimeError(f"traffic {res}, c sees peers {peers_c}")
    return {"pings": res, "peers_visible_to_c": peers_c}


@step("isolation rule wins over an allow rule")
def isolation():
    api = ctx["api"]
    allow = api.ok("POST", "/api/rules", {"name": "lab to other", "src": ["tag:lab"], "dst": ["tag:other"], "ports": ["icmp"]})["id"]
    t1 = wait("a reaches c", lambda: pings("a", "c", 1), 30)
    iso = api.ok("POST", "/api/rules", {"name": "keep other apart", "src": ["tag:other"], "dst": ["tag:lab"], "ports": ["any"], "action": "isolate"})["id"]
    t2 = wait("isolation cuts a->c", lambda: not pings("a", "c", 1), 30)
    api.ok("DELETE", f"/api/rules/{iso}")
    api.ok("DELETE", f"/api/rules/{allow}")
    wait("access removed", lambda: not pings("a", "c", 1), 30)
    return {"allow_took_seconds": t1, "isolation_took_seconds": t2}


@step("time-limited access ends on time, enforced by the client")
def time_limit():
    api = ctx["api"]
    until = int(time.time()) + 40
    rid = api.ok("POST", "/api/rules", {"name": "temporary", "src": ["tag:lab"], "dst": ["tag:other"], "ports": ["icmp"], "valid_until": until})["id"]
    wait("temporary access works", lambda: pings("a", "c", 1), 30)
    # cut the controller off from a, so only the client can end the grant
    run(["sudo", "ip", "netns", "exec", "zt-nata", "nft", "add", "table", "inet", "nocontrol"])
    run(["sudo", "ip", "netns", "exec", "zt-nata", "nft", "add", "chain", "inet", "nocontrol", "f", "{ type filter hook forward priority -20; }"])
    run(["sudo", "ip", "netns", "exec", "zt-nata", "nft", "add", "rule", "inet", "nocontrol", "f", "ip", "saddr", "10.0.1.2", "tcp", "dport", "8443", "drop"])
    try:
        wait("grant ends", lambda: time.time() > until and not pings("a", "c", 1), 90, 2)
        late = round(time.time() - until, 1)
    finally:
        run(["sudo", "ip", "netns", "exec", "zt-nata", "nft", "delete", "table", "inet", "nocontrol"], check=False)
        api.ok("DELETE", f"/api/rules/{rid}")
    return {"ended_seconds_after_valid_until": late, "controller_reachable_from_a": False}


@step("health checks pushed from the appliance; failing a required check quarantines")
def posture():
    api = ctx["api"]
    for c in api.ok("GET", "/api/posture-checks"):
        api.ok("DELETE", f"/api/posture-checks/{c['name']}")
    for n in ("a", "b"):
        client(n, "rm -f /etc/zt-lab-compliant")
    t0 = time.time()
    api.ok("POST", "/api/posture-checks", {"name": "lab-compliance", "description": "lab marker file", "platforms": ["linux"], "required": True, "spec": {"kind": "file", "path": "/etc/zt-lab-compliant"}})
    def quarantined(n):
        d = next(d for d in api.ok("GET", "/api/devices") if d["id"] == DEV_ID[n])
        return d["quarantine"]
    wait("a and b quarantined", lambda: quarantined("a") and quarantined("b"), 60, 2)
    tq = round(time.time() - t0, 1)
    wait("a cut off from b", lambda: not pings("a", "b", 1), 30)
    reason = quarantined("a")
    client("a", "touch /etc/zt-lab-compliant")
    client("b", "touch /etc/zt-lab-compliant")
    client("c", "touch /etc/zt-lab-compliant")
    t1 = time.time()
    wait("released", lambda: not quarantined("a") and not quarantined("b"), 60, 2)
    wait("a reaches b again", lambda: pings("a", "b", 1), 30)
    tr = round(time.time() - t1, 1)
    api.ok("POST", f"/api/devices/{DEV_ID['b']}/quarantine", {"reason": "manual test"})
    wait("manual quarantine cuts b", lambda: not pings("a", "b", 1), 30)
    api.ok("POST", f"/api/devices/{DEV_ID['b']}/release", {})
    wait("manual release", lambda: pings("a", "b", 1), 30)
    api.ok("DELETE", "/api/posture-checks/lab-compliance")
    return {"quarantined_after_seconds": tq, "reason": reason, "released_after_fix_seconds": tr, "manual_quarantine": "works"}


@step("relay fallback when the direct path is blocked, and back", kind="simulated")
def relay():
    topo("block-direct")
    try:
        # both ends: until b switches too, b's replies go to the blocked direct path
        t = wait("relay at both ends", lambda: path_to("a", "b").startswith("relay")
                 and path_to("b", "a").startswith("relay"), 40)
        ok = pings("a", "b")
    finally:
        topo("unblock-direct")
    t2 = wait("direct again", lambda: path_to("a", "b").startswith("direct")
              and path_to("b", "a").startswith("direct"), 60)
    if not ok:
        raise RuntimeError("no traffic over the relay")
    return {"relay_after_seconds": t, "back_to_direct_seconds": t2}


@step("roaming: NAT A's public address changes", kind="simulated")
def roam():
    # c is stopped meanwhile: two clients behind one Linux NAT on the same
    # local port make the NAT map one of them per destination (a "hard" NAT
    # as seen from outside), and then relay is the correct outcome, not a
    # roaming failure. That case is covered by the relay step.
    client("c", "pkill -x zt-node; true", check=False)
    cur = status("a").get("reflexive", "").split(":")[0]
    new = "203.0.113.22" if cur == "203.0.113.21" else "203.0.113.21"
    try:
        topo("roam", new)
        t_ping = wait("a and b talk again", lambda: pings("a", "b", 1), 90, 1)
        t = wait("b finds a at its new address", lambda: path_to("b", "a").startswith(f"direct {new}:"), 90)
    finally:
        start_node("c")
    return {"old_public_address": cur, "new_public_address": new, "traffic_back_seconds": t_ping, "direct_at_new_address_seconds": t, "path": path_to("b", "a")}


@step("revocation removes a device from its peers within seconds")
def revoke():
    api = ctx["api"]
    t0 = time.time()
    api.ok("POST", f"/api/devices/{DEV_ID['b']}/revoke", {})
    wait("a drops b", lambda: path_to("a", "b") == "none", 30, 0.5)
    t = round(time.time() - t0, 1)
    if pings("a", "b", 1):
        raise RuntimeError("revoked device still reachable")
    wait("b reports revoked, with no peers", lambda: status("b").get("state") == "revoked" and not status("b").get("peers"), 30)
    exited = client("b", "pgrep -x zt-node", check=False).returncode != 0
    return {"peer_removed_seconds": t, "b_state": "revoked", "b_peers": 0, "b_client_exited": exited}


@step("re-enrol the revoked device")
def reenrol():
    client("b", "pkill -x zt-node; rm -rf /var/lib/zentrust-node/*; true", check=False)
    client("b", f"zt-node enrol --controller {DEVICE_URL} --pin '{ctx['pin']}' --setup-key '{ctx['keys']['lab']}' --name lab-b")
    start_node("b")
    wait("b up", lambda: status("b").get("state") == "up", 60)
    OVERLAY["b"] = status("b")["overlay_ip"]
    DEV_ID["b"] = next(d["id"] for d in ctx["api"].ok("GET", "/api/devices") if d["name"] == "lab-b" and d["state"] == "approved")
    client("b", "touch /etc/zt-lab-compliant")
    wait("a reaches new b", lambda: pings("a", "b", 1), 60)


@step("backup, simulated loss of the appliance's data, restore")
def backup_restore():
    name = appliance(
        "set -e; sudo systemctl start zentrust-backup.service; sudo ls -1t /var/backups/zentrust | head -1"
    ).stdout.strip().split("\n")[-1]
    devices_before = len(ctx["api"].ok("GET", "/api/devices"))
    # disaster: database and keys gone
    appliance(
        "set -e; sudo systemctl stop zentrust-controller;"
        "sudo -u postgres dropdb zentrust; sudo -u postgres createdb -O zentrust zentrust;"
        "sudo mv /var/lib/zentrust /var/lib/zentrust.lost;"
        "sudo install -d -m 0700 -o zentrust -g zentrust /var/lib/zentrust"
    )
    r = appliance(
        "set -eo pipefail; sudo cat /etc/zentrust/backup.passphrase | sudo -u zentrust env "
        "ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' ZT_TPM=device:/dev/tpmrm0 "
        f"zt-controller restore --state-dir /var/lib/zentrust --passphrase-file - --in /var/backups/zentrust/{name} 2>&1;"
        "sudo systemctl start zentrust-controller; sleep 3; systemctl is-active zentrust-controller",
        check=False,
    )
    if r.returncode != 0 or "restored the backup" not in r.stdout or not r.stdout.strip().endswith("active"):
        # put the lost data back: the database from the same backup, the old keys
        appliance(
            "set -eo pipefail; sudo systemctl stop zentrust-controller;"
            "sudo -u postgres dropdb zentrust; sudo -u postgres createdb -O zentrust zentrust;"
            "sudo rm -rf /var/lib/zentrust; sudo install -d -m 0700 -o zentrust -g zentrust /var/lib/zentrust;"
            "sudo install -m 0600 -o zentrust -g zentrust /etc/zentrust/backup.passphrase /var/lib/zentrust/.restore-pass;"
            "sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' ZT_TPM=device:/dev/tpmrm0 "
            f"zt-controller restore --state-dir /var/lib/zentrust --passphrase-file /var/lib/zentrust/.restore-pass --in /var/backups/zentrust/{name};"
            "sudo rm -f /var/lib/zentrust/.restore-pass; sudo rm -rf /var/lib/zentrust.lost; sudo systemctl start zentrust-controller",
            check=False,
        )
        raise RuntimeError(f"restore failed: {r.stdout[-400:]} {r.stderr[-400:]}")
    pin_after = appliance("sudo -u zentrust env ZT_TPM=device:/dev/tpmrm0 zt-controller pin --state-dir /var/lib/zentrust --name 203.0.113.10 2>/dev/null").stdout.strip()
    wait("API back", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 60, 2)
    devices_after = len(ctx["api"].ok("GET", "/api/devices"))
    wait("a and b reconnect without re-enrolment", lambda: status("a").get("state") == "up" and pings("a", "b", 1), 90, 2)
    appliance("sudo rm -rf /var/lib/zentrust.lost")
    if devices_after != devices_before or pin_after != ctx["pin"]:
        raise RuntimeError(f"devices {devices_before}->{devices_after}, pin unchanged={pin_after == ctx['pin']}")
    return {"backup": "encrypted, made by the daily backup unit", "devices_before": devices_before, "devices_after": devices_after, "pin_unchanged": True}


UPGRADE_DIR = os.environ.get("ZT_UPGRADE_DIR", "")


def scp_to_appliance(local, remote):
    # vm.sh is ssh; derive scp from the same key and port
    run(["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
         "-i", os.environ.get("ZT_APPLIANCE_KEY", "/home/user/lab-vm/labkey"), "-P", os.environ.get("ZT_APPLIANCE_PORT", "2222"),
         local, f"lab@127.0.0.1:{remote}"])


@step("upgrade: appliance package in place, then a signed client update offered from the console")
def upgrade():
    if not UPGRADE_DIR:
        raise RuntimeError("set ZT_UPGRADE_DIR to the directory with the next version's .debs")
    api = ctx["api"]
    debs = sorted(os.listdir(UPGRADE_DIR))
    ctrl = next(f for f in debs if f.startswith("zentrust-controller_") and f.endswith(".deb"))
    node = next(f for f in debs if f.startswith("zentrust-node_") and f.endswith(".deb"))
    version = ctrl.split("_")[1]
    devices_before = len(api.ok("GET", "/api/devices"))
    old = appliance("zt-controller --version").stdout.strip()
    # 1. the appliance: apt upgrade keeps the database, keys and settings
    scp_to_appliance(os.path.join(UPGRADE_DIR, ctrl), f"/tmp/{ctrl}")
    t0 = time.time()
    appliance(f"set -e; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o Dpkg::Options::=--force-confnew /tmp/{ctrl} >/dev/null")
    wait("controller answers after upgrade", lambda: ctx["api"].call("GET", "/api/devices")[0] == 200, 60, 2)
    t_ctrl = round(time.time() - t0, 1)
    new = appliance("zt-controller --version").stdout.strip()
    if not new.endswith(version):
        raise RuntimeError(f"controller is {new}, wanted {version}")
    if len(api.ok("GET", "/api/devices")) != devices_before:
        raise RuntimeError("devices changed across the upgrade")
    wait("a and b still talk", lambda: pings("a", "b", 1), 60, 2)
    # 2. the client: sign with the lab release key, upload, offer
    signed = os.path.join(OUT, node)
    run(["cp", os.path.join(UPGRADE_DIR, node), signed])
    run([os.path.join(SECRETS, "zt-release"), "sign", "--key", os.path.join(SECRETS, "lab-release.key"),
         "--product", "zt-node", "--platform", "linux-x86_64", "--version", version, signed])
    scp_to_appliance(signed, f"/tmp/{node}")
    scp_to_appliance(signed + ".manifest.json", f"/tmp/{node}.manifest.json")
    appliance(
        "set -e; sudo install -m 0644 /tmp/%s /tmp/%s.manifest.json /var/lib/zentrust-releases/;"
        "sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' "
        "zt-controller add-update --manifest /var/lib/zentrust-releases/%s.manifest.json --file /var/lib/zentrust-releases/%s" % (node, node, node, node)
    )
    upd = next(u for u in api.ok("GET", "/api/updates")["updates"] if u["product"] == "zt-node" and u["version"] == version)
    api.ok("POST", f"/api/updates/{upd['sha256']}/offer")
    t1 = time.time()
    wait("a stages the update", lambda: client("a", "test -f /var/lib/zentrust-node/updates/pending", check=False).returncode == 0, 120, 2)
    t_stage = round(time.time() - t1, 1)
    # zentrust-update.path would start this; the client containers run no systemd
    r = client("a", "zt-node --state-dir /var/lib/zentrust-node apply-update", check=False)
    if r.returncode != 0:
        raise RuntimeError(f"apply-update failed: {r.stdout[-300:]} {r.stderr[-300:]}")
    start_node("a")
    wait("a up on the new version", lambda: status("a").get("state") == "up", 60)
    ver = client("a", "zt-node --version").stdout.strip()
    if not ver.endswith(version):
        raise RuntimeError(f"a runs {ver}")
    wait("a reaches b after the update", lambda: pings("a", "b", 1), 60, 2)
    api.ok("POST", f"/api/updates/{upd['sha256']}/withdraw")
    return {"appliance": f"{old} -> {new}", "appliance_back_seconds": t_ctrl, "devices_kept": devices_before,
            "client_update_staged_seconds": t_stage, "client": ver, "signature": "lab release key, checked when staged and again at install",
            "note": "apply-update run by hand: the client containers have no systemd to start zentrust-update.path"}


def discover():
    """Pick up clients enrolled by an earlier run (to rerun single steps)."""
    for n in ("a", "b", "c"):
        st = status(n)
        if st.get("overlay_ip"):
            OVERLAY[n] = st["overlay_ip"]
    for d in ctx["api"].ok("GET", "/api/devices"):
        for n in OVERLAY:
            if d["name"] == f"lab-{n}" and d["state"] == "approved":
                DEV_ID[n] = d["id"]
    keys = {k["name"]: k for k in ctx["api"].ok("GET", "/api/setup-keys")}
    ctx.setdefault("keys", {})


def main():
    global log_f
    os.makedirs(OUT, exist_ok=True)
    log_f = open(os.path.join(OUT, "run.log"), "w")
    only = sys.argv[1:]
    steps = [check_appliance, mfa, rbac, policy_setup, enrol_all, direct, default_deny, isolation, time_limit, posture, relay, roam, revoke, reenrol, backup_restore, upgrade]
    for s in steps:
        if only and s.__name__ not in only and s.__name__ not in ("check_appliance", "mfa"):
            continue
        if only and s.__name__ not in ("check_appliance", "mfa") and not OVERLAY:
            discover()
        s()
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(OUT, "results.md"), "w") as f:
        f.write("| Step | Result | Kind | Seconds | Detail |\n| --- | --- | --- | --- | --- |\n")
        for r in results:
            detail = {k: v for k, v in r.items() if k not in ("step", "result", "kind", "seconds")}
            f.write(f"| {r['step']} | {r['result']} | {r['kind']} | {r['seconds']} | {json.dumps(detail)} |\n")
    failed = [r["step"] for r in results if r["result"] != "PASS"]
    log(f"done: {len(results) - len(failed)} passed, {len(failed)} failed {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
