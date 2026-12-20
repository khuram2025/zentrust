"""Standalone subnet gateway. Dedicated Ethernet ports live outside the host namespace."""
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operations as op

NS = "zt-gateway"
HOST = "ztgw-host"
LINK = "ztgw-link"
GATEWAY = "169.254.251.1"
REMOTE = "169.254.251.2"
UNIT = "zt-gateway.service"
CONFIG = op.STATE/"gateway.json"
STATE = op.STATE/"gateway"
STATUS = op.ETC/"gateway-state.json"
NODE = "/usr/lib/zentrust/gateway-node"
NET = ip.IPv4Network
ADDR = ip.IPv4Address
PRIVATE = tuple(map(NET, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]))
EMPTY = {"ports": [], "routes": []}


class Invalid(ValueError):
    pass


def check(cond, message):
    if not cond:
        raise Invalid(message)


def run(*args, data=None, timeout=12):
    return sp.run(args, input=data, check=True, text=True, stdout=sp.PIPE,
                  stderr=sp.PIPE, timeout=timeout).stdout.strip()


def sql(query):
    return run("runuser", "-u", "zentrust", "--", "psql", "-XAt", "-v",
               "ON_ERROR_STOP=1", "-d", "zentrust", "-c", query)


def config():
    return json.loads(op.read(CONFIG, json.dumps(EMPTY)))


def revision(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def addr_ok(a):
    return any(a.subnet_of(p) for p in PRIVATE)


def validate(cfg, inventory, protected):
    check(isinstance(cfg, dict) and set(cfg) == {"ports", "routes"}, "Invalid routing configuration.")
    for key in cfg:
        check(isinstance(cfg[key], list) and len(cfg[key]) <= (8 if key == "ports" else 24),
              "Up to 8 interfaces and 24 routes are supported.")
    ports = {}
    for row in cfg["ports"]:
        check(isinstance(row, dict) and set(row) == {"name", "mac", "address"}
              and all(type(v) is str for v in row.values()), "Invalid interface.")
        name = row["name"]
        check(re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", name) and name not in ports and
              re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", row["mac"]) and
              inventory.get(name) == row["mac"], "Choose a free dedicated NIC. Check its MAC address.")
        a = ip.IPv4Interface(row["address"])
        check(str(a) == row["address"] and 8 <= a.network.prefixlen <= 30 and addr_ok(a.network)
              and a.ip not in (a.network.network_address, a.network.broadcast_address),
              "Use a private host address and prefix, for example 172.20.8.1/24.")
        check(not any(a.network.overlaps(n) for n in protected + [p.network for p in ports.values()]),
              "Interface overlaps a protected network or another port.")
        ports[name] = a
    routes = []
    for row in cfg["routes"]:
        check(isinstance(row, dict) and set(row) == {"interface", "prefix", "via"} and
              all(type(v) is str for v in row.values()), "Invalid route.")
        a = ports.get(row["interface"])
        check(a is not None, "Remove dependent routes before removing an interface.")
        dst = NET(row["prefix"])
        check(str(dst) == row["prefix"] and addr_ok(dst) and
              not any(dst.overlaps(n) for n in protected + routes),
              "Choose a distinct private subnet outside management, client and existing routes.")
        if row["via"]:
            via = ADDR(row["via"])
            check(via in a.network and via not in (a.ip, a.network.network_address, a.network.broadcast_address)
                  and not any(dst.overlaps(p.network) for p in ports.values()),
                  "Use a different on-link next hop and a remote destination.")
        else:
            check(dst.subnet_of(a.network) and dst.prefixlen <= 32 and dst != NET(str(a.ip)+"/32"),
                  "A directly connected destination must be on the selected interface.")
        routes.append(dst)
    return ports


def links(ns=None):
    return json.loads(run("ip", *(["-n", ns] if ns else []), "-j", "addr", "show"))


def routes(ns=None):
    return json.loads(run("ip", *(["-n", ns] if ns else []), "-j", "-4", "route", "show"))


def inventory(cfg):
    management = op.read(op.ETC/"directory-enabled")
    ha = (op.ETC/"ha-address").exists() or not (op.ETC/"standalone").exists()
    reserved = {r.get("dev") for r in routes() if r.get("dst") == "default"}
    active = Path("/run/netns/"+NS).exists()
    ports = {p["name"]: p for p in cfg["ports"]}
    result = []
    for ns in [None] + ([NS] if active else []) + (["zt-routing"] if Path("/run/netns/zt-routing").exists() else []):
        for row in links(ns):
            name = row["ifname"]
            if name in ("lo", HOST, LINK, "zt0"):
                continue
            mac = row.get("address", "")
            addr = [a["local"]+"/"+str(a["prefixlen"]) for a in row.get("addr_info", []) if a["family"] == "inet"]
            managed = name in ports and mac == ports[name]["mac"]
            phys = bool(re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", name)) and (Path("/sys/class/net")/name/"device").exists()
            role = "Reserved"
            if name in reserved or any(v.split("/")[0] == management for v in addr) or name == "ztmgmt":
                role = "Management"
            elif name == "ztha":
                role = "HA"
            elif ns == "zt-routing":
                role = "Transit"
            elif not ha and not row.get("master") and (ns == NS and managed or
                     ns is None and phys and all(a.get("dynamic") or a.get("scope")!="global" for a in row.get("addr_info", []))):
                role = "Gateway" if managed else "Available"
            result.append(dict(name=name, mac=mac, addresses=addr[:8], role=role, mtu=row["mtu"],
                               up="LOWER_UP" in row["flags"], enabled="UP" in row["flags"]))
    return sorted(result, key=lambda x: x["name"])


def validate_local(cfg):
    check((op.ETC/"standalone").exists() and not (op.ETC/"ha-address").exists()
          and (op.ETC/"directory-enabled").exists(), "Standalone appliance required.")
    inv = inventory(config())
    allowed = {p["name"]:p["mac"] for p in inv if p["role"] in ("Available", "Gateway")}
    protected = [NET(json.loads((op.STATE/"setup-plan.json").read_bytes())["overlay"])]
    protected.extend(NET(a) for a in sql("SELECT pool FROM mesh_networks WHERE pool IS NOT NULL").splitlines())
    replacing = {p.get("name") for p in cfg.get("ports", []) if isinstance(p,dict)}
    protected.extend(NET(r["dst"], strict=False) for r in routes() if r.get("dst") not in (None,"default")
                     and r.get("dev") != HOST and r.get("dev") not in replacing)
    node = json.loads(op.read(STATE/"enrolment.json", "{}"))
    device = str(uuid.UUID(node["device_id"])) if node else "00000000-0000-0000-0000-000000000000"
    advertised = sql("SELECT DISTINCT unnest(approved_routes) FROM devices WHERE state='approved' AND id<>'"+device+"'")
    protected.extend(NET(n) for n in advertised.splitlines() if n != "0.0.0.0/0")
    return validate(cfg, allowed, protected)


def snapshot():
    cfg = config()
    active = Path("/run/netns/"+NS).exists()
    table = []
    for scope in [None] + ([NS] if active else []) + (["zt-routing"] if Path("/run/netns/zt-routing").exists() else []):
        for r in routes(scope):
            dev = r.get("dev", "")
            if dev in [HOST, LINK, "zt0"]:
                continue
            table.append(dict(interface=dev,prefix=r.get("dst", "default"),via=r.get("gateway",""),
                              source=r.get("protocol","static"),metric=r.get("metric",0),
                              scope={None:"System",NS:"Gateway","zt-routing":"Transit"}[scope]))
    node = json.loads(op.read(STATE/"enrolment.json", "{}"))
    status = json.loads(op.read(STATE/"status.json", "{}"))
    doc = dict(config=cfg, revision=revision(cfg), time=int(time.time()), interfaces=inventory(cfg),
               table=table[:128], truncated=len(table)>128, device=node.get("device_id"),
               standalone=(op.ETC/"standalone").exists() and not (op.ETC/"ha-address").exists(),
               state="Off" if not cfg["ports"] else "Stopped" if not active else "Ready" if not cfg["routes"] else
               "Online" if status.get("state")=="up" and (STATE/"status.json").stat().st_mtime>time.time()-12 else "Starting")
    op.atomic(STATUS,json.dumps(doc).encode(),0o644)


def apply(req):
    old = config()
    check(req["release"] == revision(old), "Routing changed in another session. Refresh and review.")
    cfg = req["routing"]
    validate_local(cfg)
    check(cfg != old, "No routing changes.")
    removed = {r["prefix"] for r in old["routes"] if r not in cfg["routes"]}
    if removed and (STATE/"enrolment.json").exists():
        device = str(uuid.UUID(json.loads((STATE/"enrolment.json").read_bytes())["device_id"]))
        approved = sql("SELECT unnest(approved_routes) FROM devices WHERE id='"+device+"'")
        check(not removed.intersection(approved.splitlines()), "Withdraw the route approval first.")
    run("systemctl", "stop", UNIT, timeout=35)
    try:
        op.atomic(CONFIG,json.dumps(cfg).encode())
        if cfg["ports"]:
            run("systemctl","start",UNIT,timeout=50)
        if cfg["routes"]:
            for _ in range(24):
                if op.ok("ip", "-n", NS, "link", "show", "zt0"):
                    break
                time.sleep(0.5)
            else:
                raise Invalid("Gateway tunnel unavailable.")
        snapshot()
    except Exception:
        run("systemctl","stop",UNIT,timeout=35)
        op.atomic(CONFIG,json.dumps(old).encode())
        if old["ports"]:
            run("systemctl","start",UNIT,timeout=50)
        raise Invalid("Could not start the gateway. Previous settings restored.") from None


def down():
    if Path("/run/netns/"+NS).exists() and Path("/run/zt-gateway-owned").exists():
        for p in config()["ports"]:
            name = p["name"]
            if re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", name):
                op.ok("ip","-n",NS,"addr","flush","dev",name)
                op.ok("ip","-n",NS,"link","set",name,"down")
                op.ok("ip","-n",NS,"link","set",name,"netns","1")
        run("ip","netns","del",NS)
        Path("/run/zt-gateway-owned").unlink(missing_ok=True)


def up():
    cfg = config()
    if not cfg["ports"]:
        return
    validate_local(cfg)
    controller = str(ADDR(op.read(op.ETC/"directory-enabled")))
    check(not Path("/sys/class/net/"+HOST).exists() and not Path("/run/netns/"+NS).exists(), "Gateway busy.")
    run("ip","netns","add",NS)
    Path("/run/zt-gateway-owned").touch(mode=0o600)
    def ns(*args, **kw):
        return run("ip","netns","exec",NS,*args,**kw)
    ns("ip","link","set","lo","up")
    ns("sysctl","-qw","net.ipv6.conf.all.disable_ipv6=1")
    ns("sysctl","-qw","net.ipv6.conf.default.disable_ipv6=1")
    run("ip","link","add",HOST,"type","veth","peer","name",LINK,"netns",NS)
    run("ip","addr","add",GATEWAY+"/30","dev",HOST)
    run("ip","link","set",HOST,"up")
    # The UDP relay binds to wildcard. Its replies must come from the edge
    # address in the signed map, even over this private point-to-point link.
    # Deleting the veth removes this single host route automatically.
    run("ip","route","add",REMOTE+"/32","dev",HOST,"src",controller)
    ns("ip","addr","add",REMOTE+"/30","dev",LINK)
    ns("ip","link","set",LINK,"up")
    ns("ip","route","add",controller+"/32","via",GATEWAY,"dev",LINK)
    # Only allow traffic between the authenticated tunnel and its configured LAN.
    forward = "\n".join('iifname "zt0" oifname "%s" ip daddr %s accept' %
                        (r["interface"],r["prefix"]) for r in cfg["routes"])
    ns("nft","-f","-",data=f"""table inet zt_gateway_guard {{
 chain input {{ type filter hook input priority -20; policy drop;
  iifname "lo" accept
  iifname "{LINK}" ip saddr {{ {controller}, {GATEWAY} }} ct state established,related accept
  iifname "{LINK}" ip saddr {controller} udp sport 3478 udp dport 41641 accept
 }}
 chain forward {{ type filter hook forward priority -20; policy drop;
  {forward}
  oifname "zt0" ct state established,related accept
 }}
}}""")
    for p in cfg["ports"]:
        name=p["name"]
        run("ip","link","set",name,"netns",NS)
        ns("ip","addr","flush","dev",name)
        ns("ip","addr","add",p["address"],"dev",name)
        ns("ip","link","set",name,"up")
    for r in cfg["routes"]:
        if r["via"]:
            ns("ip","route","add",r["prefix"],"via",r["via"],"dev",r["interface"],"proto","static")
    if not cfg["routes"]:
        return
    STATE.mkdir(mode=0o700,exist_ok=True)
    if not (STATE/"enrolment.json").exists():
        pin = op.read(op.STATE/"device.pin")
        key = run("runuser","-u","zentrust","--","zt-controller","create-setup-key",
                  "--name","Appliance gateway","--hours","1")
        ns(NODE,"--state-dir",str(STATE),"enrol","--controller","https://"+GATEWAY+":8443",
           "--pin",pin,"--name","appliance-gateway","--setup-key-stdin",data=key+"\n",timeout=20)
    uuid.UUID(json.loads((STATE/"enrolment.json").read_bytes())["device_id"])


def serve():
    cfg=config()
    if not cfg["ports"]:
        return
    if not cfg["routes"]:
        os.execl("/usr/bin/sleep","sleep","infinity")
    args=[NODE,"--state-dir",str(STATE),"up","--tun-name","zt0","--no-local-candidates",
          "--relay-only","--port-mapping","off","--no-dns","--no-auto-update"]
    for row in cfg["routes"]:
        args.extend(["--advertise-route",row["prefix"]])
    os.execvp("ip",["ip","netns","exec",NS]+args)


if __name__ == "__main__":
    {"up":up,"down":down,"serve":serve,"snapshot":snapshot}[sys.argv[1]]()
