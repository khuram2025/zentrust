"""Owner-managed standalone enrollment. Never install credentials supplied by a browser."""
import base64
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operations as op

VIEW = op.ETC / "standalone-state.json"
SEED = op.STATE / "enrollment-key"
CONFIG = op.ETC / "connector.json"
MARKER = op.ETC / "standalone"
ROOT = Path("/opt/zentrust/evaluation.pub")
TRIAL = Path("/run/netplan/99-zt-management.yaml")
PLAN = Path("/etc/netplan/99-zt-management.yaml")
UNIT = "zt-ip-revert"
LINK = "zt-connector.service"
TIMER = "zt-feed-check.timer"
READY = Path("/run/zt-outbound/lease")


def publish(data):
    op.atomic(VIEW, json.dumps(data).encode(), 0o640)
    os.chown(VIEW, 0, grp.getgrnam("zentrust").gr_gid)


def refresh():
    data = json.loads(op.read(VIEW, "{}"))
    if data.get("tunnel") and op.read(MARKER) != "cloud-v1":
        data["lease"] = int(op.read(READY, "0"))
        publish(data)


def context():
    op.require((op.ETC/"directory-enabled").is_file() and not (op.ETC/"ha-address").exists(),
               "Standalone only")
    return json.loads(op.read(VIEW, "{}"))


def revert(state):
    TRIAL.unlink(missing_ok=True)
    state.pop("trial", None)
    publish(state)
    op.run("netplan", "apply", umask=0o022)
    restore_gateway()


def restore_gateway():
    if Path("/run/zt-gateway-owned").exists():
        from gateway import restore_link
        for _ in range(15):
            try:
                restore_link()
                return
            except op.sp.CalledProcessError:
                time.sleep(1)
        restore_link()


def has_management_lease(dev):
    current = op.read(op.ETC/"directory-enabled")
    rows = json.loads(op.output("ip", "-j", "-4", "addr", "show", "dev", dev))
    return any(a["local"] == current and a.get("dynamic") for row in rows for a in row.get("addr_info", []))


def static(action, profile, state):
    if action != "static-trial":
        op.require(TRIAL.is_file() and state.get("trial"), "No pending address trial")
        if action == "static-confirm":
            op.require(time.time() < state["trial"]["until"] and
                       op.ok("systemctl", "is-active", "--quiet", UNIT+".timer"), "Trial expired")
            automatic = state["trial"].get("mode") == "dhcp"
            if automatic:
                op.require(has_management_lease(state["trial"]["adapter"]), "Management reservation does not match")
            restore_gateway()
            op.atomic(PLAN, TRIAL.read_bytes())
            if automatic:
                state.pop("trial")
                state.pop("static", None)
            else:
                state["static"] = state.pop("trial")
                state["static"].pop("until")
            TRIAL.unlink()
            publish(state)
        else:
            revert(state)
        op.run("systemctl", "stop", UNIT+".timer")
        return "Network trial finished."
    automatic = profile == {"mode":"dhcp"}
    op.require(not TRIAL.exists() and not op.ok("systemctl", "is-active", "--quiet", UNIT+".timer")
               and (automatic or set(profile) == {"prefix", "gateway", "dns"}), "Invalid IP trial")
    addr = op.read(op.ETC/"directory-enabled")
    ports = [p["ifname"] for p in json.loads(op.output("ip", "-j", "-4", "addr"))
             if any(a["local"] == addr for a in p.get("addr_info", []))]
    op.require(len(ports) == 1 and re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", ports[0]),
               "Unknown management adapter")
    cfg = {"dhcp4":True} if automatic else management_static(addr, profile)
    TRIAL.parent.mkdir(exist_ok=True)
    op.atomic(TRIAL, json.dumps({"network":{"version":2, "ethernets":{ports[0]:cfg}}}).encode())
    try:
        op.run("netplan", "generate", umask=0o022)
        op.run("systemd-run", "--unit="+UNIT, "--on-active=90s", "--timer-property=AccuracySec=1s",
               "/usr/bin/python3", "-IB", __file__, "revert")
        state["trial"] = dict(profile, adapter=ports[0], until=int(time.time())+90)
        publish(state)
        op.run("netplan", "apply", umask=0o022, timeout=30)
        if automatic:
            for _ in range(20):
                if has_management_lease(ports[0]):
                    break
                time.sleep(1)
            else:
                revert(state)
                op.ok("systemctl", "stop", UNIT+".timer")
                return "No matching DHCP reservation. Restored the previous management settings."
        restore_gateway()
    except BaseException:
        revert(state)
        op.ok("systemctl", "stop", UNIT+".timer")
        raise
    return "Confirm network access within 90 seconds."


def management_static(addr, profile):
    prefix = profile["prefix"]
    op.require(type(prefix) is int and 8 <= prefix <= 30, "Invalid prefix")
    iface = ipaddress.IPv4Interface(f"{addr}/{prefix}")
    net = iface.network
    gw = ipaddress.IPv4Address(str(profile["gateway"]))
    dns = ipaddress.IPv4Address(str(profile["dns"]))
    overlay = ipaddress.IPv4Network(json.loads(op.read(op.STATE/"setup-plan.json"))["overlay"])
    op.require(net.is_private and not net.overlaps(overlay) and gw in net and
               gw != iface.ip and all(a not in (net.network_address, net.broadcast_address)
               for a in (iface.ip, gw)) and not (dns.is_unspecified or dns.is_multicast or dns.is_loopback),
               "Invalid gateway, subnet or DNS")
    return {"dhcp4":False, "addresses":[str(iface)], "routes":[{"to":"default","via":str(gw)}],
           "nameservers":{"addresses":[str(dns)]}}


def request_info(directory):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = Ed25519PrivateKey.from_private_bytes(SEED.read_bytes())
    return dict(controller=directory["id"],
                public=key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                pin_digest=hashlib.sha256(op.read(op.STATE/"device.pin").encode()).hexdigest())


def enroll(profile, directory, state):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    op.require(not CONFIG.exists() and not state.get("enrolled") and SEED.exists(), "Already configured")
    body = base64.b64decode(profile["body"], validate=True)
    load_pem_public_key(ROOT.read_bytes()).verify(bytes.fromhex(profile["signature"]), body)
    spec = json.loads(body)
    op.require(spec["purpose"] == "zt-lab-managed-v1" and spec["request"] == request_info(directory)
               and time.time() < spec["expires"] <= time.time()+300
               and re.fullmatch("[a-z0-9][a-z0-9-]{1,39}",spec["tenant"])
               and re.fullmatch("[a-f0-9]{16}",spec["network"])
               and re.fullmatch("[a-f0-9]{64}",spec["release_key"]), "Invalid enrollment")
    cfg = dict(id="controller",key=SEED.read_bytes().hex(),
               url="https://zentryc.com/zt-lab/v1/tenants/"+spec["tenant"],
               network=spec["network"],pin_digest=spec["request"]["pin_digest"],mode="nat",standalone=True)
    client = op.edge()
    try:
        client.request(cfg, "/activate", spec["invitation"])
    except RuntimeError:
        # A previous request may have committed before its response was received.
        client.request(cfg, "/authority")
    client.request(cfg, "/authority")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(spec["release_key"]))
    trusted = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    for name, data in [("channel",b"lab"), ("feed",(cfg["url"]+"/feed/controller").encode()),
                       ("release.pub",trusted)]:
        op.atomic(op.ETC/name,data)
    if not (op.STATE/"sequence").exists():
        op.atomic(op.STATE/"sequence",b"0")
    op.atomic(CONFIG,json.dumps(cfg).encode())
    op.atomic(MARKER,b"managed-v1")
    try:
        op.run("systemctl","enable","--now",TIMER)
        state.update(enrolled=True,tenant=spec["tenant"],network=spec["network"],tunnel=False)
        state.pop("request",None)
        publish(state)
    except BaseException:
        CONFIG.unlink(missing_ok=True)
        MARKER.unlink(missing_ok=True)
        raise
    return "Enrolled in signed lab updates. Enable the outbound tunnel separately."


def perform(action, profile):
    state = context()
    if action.startswith("static-"):
        return static(action, profile, state)
    op.require(not TRIAL.exists(), "Finish the network trial")
    directory = json.loads(op.read(op.ETC/"directory-state.json", "{}"))
    op.require(not (op.STATE / "cloud-mode").exists(), "Use cloud settings")
    if action in ("prepare-managed", "enroll-managed"):
        op.require(directory.get("connected") and time.time()-directory["seen"] < 210
                   and not CONFIG.exists() and not MARKER.exists(), "Register first")
        if action == "prepare-managed":
            if not SEED.exists():
                op.atomic(SEED, os.urandom(32))
            state["request"] = request_info(directory)
            publish(state)
            return "Save the enrollment request and obtain a signed approval."
        return enroll(profile, directory, state)
    op.require(op.read(MARKER) == "managed-v1" and state.get("enrolled"), "Managed enrollment required")
    if action == "start-tunnel":
        op.run("systemctl", "enable", "--now", LINK)
        for _ in range(20):
            if int(op.read(READY,"0")) > time.time():
                state.update(tunnel=True, lease=int(op.read(READY)))
                publish(state)
                return "Outbound connection registered."
            time.sleep(1)
        op.run("systemctl", "disable", "--now", LINK)
        raise ValueError("Lease unavailable")
    op.require(action in ("stop-tunnel", "leave-managed"), "Unknown action")
    op.run("systemctl", "disable", "--now", LINK)
    state.update(tunnel=False, lease=0)
    publish(state)
    if action == "leave-managed":
        op.run("systemctl", "disable", "--now", TIMER, "zt-feed-check.service")
        for path in [CONFIG, MARKER, SEED, op.ETC/"channel", op.ETC/"feed", op.ETC/"release.pub"]:
            path.unlink(missing_ok=True)
        state = {key:val for key,val in state.items() if key=="static"}
        publish(state)
        return "Local enrollment removed. Retire the tenant on the gateway."
    return "Outbound tunnel stopped."


if __name__ == "__main__" and sys.argv[1:] == ["revert"]:
    with (op.STATE/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if TRIAL.exists():
            revert(context())
