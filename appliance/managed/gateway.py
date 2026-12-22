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
LEASE_LIMITS = Path("/run/zt-gateway-protected.json")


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
    cfg = json.loads(op.read(CONFIG, json.dumps(EMPTY)))
    # Published before source selection existed. Keep forwarding on upgrade.
    for row in cfg["routes"]:
        row.setdefault("mode", "nat")
    return cfg


def normalize_modes(cfg, old):
    if isinstance(cfg, dict) and isinstance(cfg.get("routes"), list):
        for row in cfg["routes"]:
            if isinstance(row, dict) and "mode" not in row:
                previous = next((r for r in old["routes"] if r["prefix"] == row.get("prefix")), None)
                row["mode"] = previous.get("mode", "nat") if previous else "routed"


def route_fields(row):
    fields = {"interface", "prefix", "via"}
    return (isinstance(row, dict) and fields <= set(row) <= fields | {"network", "mode"}
            and all(type(v) is str for v in row.values())
            and row.get("mode", "routed") in ("routed", "nat"))


def routed_plan(cfg):
    rows = [r for r in active_routes(cfg) if r.get("mode", "routed") == "routed"]
    pools = {}
    if any(r.get("network") for r in rows):
        pools = dict(line.split("|", 1) for line in sql(
            "SELECT id,pool FROM mesh_networks WHERE pool<>''").splitlines())
    plan = {}
    for r in rows:
        network = r.get("network")
        if not network:
            plan[r["prefix"]] = None
            continue
        check(network in pools, "Configure a client IPv4 pool for routed mode or choose NAT.")
        pool = NET(pools[network])
        check(addr_ok(pool) and 16 <= pool.prefixlen <= 29, "Invalid client pool.")
        plan[r["prefix"]] = [network, str(pool)]
    return plan


def forward_rules(cfg, plan, overlay):
    lines = []
    for r in active_routes(cfg):
        scope = plan.get(r["prefix"])
        source = NET(scope[1] if scope else overlay)
        lines.append('iifname "zt0" oifname "%s" ip saddr %s ip daddr %s accept' %
                     (r["interface"], source, r["prefix"]))
    return "\n".join(lines)


def reply_rules(cfg):
    """Answers to the gateway's own checks of a target behind its routes.

    Only replies: nothing on the LAN can open a connection to the gateway.
    """
    ports = sorted({r["interface"] for r in active_routes(cfg)})
    return "\n".join('iifname "%s" ct state established accept' % p for p in ports)


def revision(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def addr_ok(a):
    return any(a.subnet_of(p) for p in PRIVATE)


def dhcp(p):
    return p.get("mode", "static") == "dhcp"


def enabled(p):
    return p.get("enabled", True)


def active_routes(cfg):
    live = {p["name"] for p in cfg["ports"] if enabled(p)}
    return [r for r in cfg["routes"] if r["interface"] in live]


def validate_drafts(rows):
    check(isinstance(rows, list) and len(rows) <= 8, "Save up to eight draft routes.")
    seen = set()
    for row in rows:
        check(route_fields(row) and
              re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", row["interface"]) and
              ("network" not in row or re.fullmatch(r"[a-f0-9]{16}", row["network"])),
              "Invalid draft interface or network.")
        dst = NET(row["prefix"])
        check(addr_ok(dst) and str(dst) == row["prefix"], "Use a private IPv4 prefix for the draft.")
        if row["via"]:
            ADDR(row["via"])
        ident = (row.get("network"), row["prefix"])
        check(ident not in seen, "A draft for this destination exists in this scope. Edit that draft.")
        seen.add(ident)


def validate(cfg, inventory, protected, leases=None):
    check(isinstance(cfg, dict) and set(cfg) in ({"ports", "routes"}, {"ports", "routes", "drafts"}),
          "Invalid routing configuration.")
    validate_drafts(cfg.get("drafts", []))
    for key in ("ports", "routes"):
        check(isinstance(cfg[key], list) and len(cfg[key]) <= (8 if key == "ports" else 24),
              "Up to 8 interfaces and 24 routes are supported.")
    ports = {}
    for row in cfg["ports"]:
        check(isinstance(row, dict) and {"name", "mac", "address"} <= set(row)
              and set(row) <= {"name", "mac", "address", "mode", "enabled"}
              and all(type(v) is str for k,v in row.items() if k != "enabled")
              and type(enabled(row)) is bool and row.get("mode","static") in ("static","dhcp"),
              "Invalid interface.")
        name = row["name"]
        check(re.fullmatch(r"(?:en|eth)[a-zA-Z0-9]{1,12}", name) and name not in ports and
              re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", row["mac"]) and
              inventory.get(name) == row["mac"], "Choose a free dedicated NIC. Check its MAC address.")
        address = row["address"]
        if dhcp(row):
            check(not address, "DHCP addresses are assigned by the server.")
            address = (leases or {}).get(name)
            if not address:
                ports[name] = None
                continue
        a = ip.IPv4Interface(address)
        check(str(a) == address and 8 <= a.network.prefixlen <= 30 and addr_ok(a.network)
              and a.ip not in (a.network.network_address, a.network.broadcast_address),
              "Use a private host address and prefix, for example 172.20.8.1/24.")
        check(not any(a.network.overlaps(n) for n in protected + [p.network for p in ports.values() if p]),
              "Interface overlaps a protected network or another port.")
        ports[name] = a
    routes = []
    for row in cfg["routes"]:
        check(route_fields(row), "Invalid route or source mode.")
        if "network" in row:
            check(re.fullmatch(r"[a-f0-9]{16}", row["network"]), "Choose a valid network.")
        a = ports.get(row["interface"])
        check(row["interface"] in ports, "Remove dependent routes before removing an interface.")
        try:
            dst = NET(row["prefix"], strict=False)
        except ValueError:
            raise Invalid("Enter an IPv4 destination with prefix length, for example 172.20.8.0/24.") from None
        check(str(dst) == row["prefix"], f"Use the network address {dst}.")
        check(addr_ok(dst), "Use a private IPv4 subnet within 10/8, 172.16/12 or 192.168/16.")
        check(not any(dst.overlaps(n) for n in protected),
              "Destination overlaps management, a client address pool or another protected route.")
        check(not any(dst.overlaps(n) for n in routes),
              "Destination overlaps an existing route. Edit its scope instead of adding a duplicate.")
        if row["via"]:
            via = ADDR(row["via"])
            check((not a or (via in a.network and via not in (a.ip, a.network.network_address, a.network.broadcast_address)))
                  and not any(dst.overlaps(p.network) for p in ports.values() if p),
                  "Use a different on-link next hop and a remote destination.")
        elif a:
            check(dst.subnet_of(a.network) and dst != NET(str(a.ip)+"/32"),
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
    defaults = [r for r in routes() if r.get("dst") == "default"]
    reserved = {r.get("dev") for r in defaults}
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
            primary = ns is None and (any(v.split("/")[0] == management for v in addr) or name == "ztmgmt")
            if primary:
                role = "Management"
            elif name in reserved:
                role = "System route"
            elif name == "ztha":
                role = "HA"
            elif ns == "zt-routing":
                role = "Transit"
            elif not ha and not row.get("master") and (ns == NS and managed or
                     ns is None and phys and all(a.get("dynamic") or a.get("scope")!="global" for a in row.get("addr_info", []))):
                role = "Gateway" if managed else "Available"
            dynamic = any(a.get("dynamic") for a in row.get("addr_info", []) if a["family"]=="inet")
            mode = ("dhcp" if dhcp(ports[name]) else "static") if managed else (
                "dhcp" if dynamic else "static" if addr else "none")
            result.append(dict(name=name, mac=mac, addresses=addr[:8], role=role, mtu=row["mtu"],
                               mode=mode, primary=primary,
                               gateway=next((r.get("gateway","") for r in defaults if r.get("dev")==name),""),
                               up="LOWER_UP" in row["flags"], enabled="UP" in row["flags"]))
    return sorted(result, key=lambda x: (not x["primary"], x["name"]))


def validate_local(cfg, starting=False):
    check((op.ETC/"standalone").exists() and not (op.ETC/"ha-address").exists()
          and (op.ETC/"directory-enabled").exists(), "Standalone appliance required.")
    inv = inventory(config())
    check(any(p["primary"] for p in inv), "Management interface cannot be identified. Changes are paused.")
    allowed = {p["name"]:p["mac"] for p in inv if not p["primary"] and p["role"] in ("Available", "Gateway")}
    check(isinstance(cfg,dict) and isinstance(cfg.get("ports"), list)
          and all(isinstance(p,dict) and isinstance(p.get("name"),str) for p in cfg["ports"]),
          "Invalid interface list.")
    check(not any(p["name"] == n["name"] or p.get("mac") == n["mac"]
                  for p in cfg["ports"] for n in inv if n["primary"]),
          "The primary management port cannot be disabled or reassigned.")
    protected = [NET(json.loads((op.STATE/"setup-plan.json").read_bytes())["overlay"])]
    protected.extend(NET(a) for a in sql("SELECT pool FROM mesh_networks WHERE pool<>'' ").splitlines())
    replacing = {p.get("name") for p in cfg.get("ports", []) if isinstance(p,dict)}
    protected.extend(NET(r["dst"], strict=False) for r in routes() if r.get("dst") not in (None,"default")
                     and r.get("dev") != HOST and r.get("dev") not in replacing)
    node = json.loads(op.read(STATE/"enrolment.json", "{}"))
    device = str(uuid.UUID(node["device_id"])) if node else "00000000-0000-0000-0000-000000000000"
    advertised = sql("SELECT DISTINCT unnest(approved_routes) FROM devices WHERE state='approved' AND id<>'"+device+"'")
    protected.extend(NET(n) for n in advertised.splitlines() if n != "0.0.0.0/0")
    leases = {p["name"]:p["addresses"][0] for p in inv
              if p["role"] in ("Gateway","Available") and p["mode"]=="dhcp" and p["addresses"] and not starting}
    ports = validate(cfg, allowed, protected, leases)
    routed_plan(cfg)
    if starting:
        op.atomic(LEASE_LIMITS,json.dumps([str(n) for n in protected]).encode())
    else:
        old = config()
        scopes = {r["network"] for r in cfg["routes"] if r not in old["routes"] and "network" in r}
        if scopes:
            check(scopes <= set(sql("SELECT id FROM mesh_networks").splitlines()),
                  "The selected network no longer exists. Refresh and select another network.")
        for route in cfg["routes"]:
            if route not in old["routes"]:
                check(ports[route["interface"]] and any(enabled(p) and p["name"]==route["interface"]
                      for p in cfg["ports"]), "Enable this interface and wait for its IPv4 address first.")
    return ports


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
    doc = dict(overlay=json.loads(op.read(op.STATE/"setup-plan.json", "{}")).get("overlay"), config=cfg, revision=revision(cfg), time=int(time.time()), interfaces=inventory(cfg),
               table=table[:128], truncated=len(table)>128, device=node.get("device_id"),
               standalone=(op.ETC/"standalone").exists() and not (op.ETC/"ha-address").exists(),
               state="Off" if not any(map(enabled,cfg["ports"])) else "Stopped" if not active else "Ready" if not active_routes(cfg) else
               "Online" if status.get("state")=="up" and (STATE/"status.json").stat().st_mtime>time.time()-12 else "Starting")
    op.atomic(STATUS,json.dumps(doc).encode(),0o644)


def sync_scopes(cfg):
    """Publish an exact allowlist before the node advertises any destination."""
    if not (STATE/"enrolment.json").exists():
        return
    device = str(uuid.UUID(json.loads((STATE/"enrolment.json").read_bytes())["device_id"]))
    active = {r["prefix"]: r.get("network", "") for r in active_routes(cfg)}
    # Encode the document as hex so no user-provided SQL syntax reaches psql.
    payload = json.dumps({device: active}).encode().hex()
    sql("INSERT INTO settings(key,value) VALUES ('appliance_routes',"
        "convert_from(decode('" + payload + "','hex'),'UTF8')::jsonb) "
        "ON CONFLICT(key) DO UPDATE SET value = settings.value || excluded.value")


def apply(req):
    check(not Path("/run/netplan/99-zt-management.yaml").exists(), "Finish the management address trial first.")
    old = config()
    check(req["release"] == revision(old), "Routing changed in another session. Refresh and review.")
    cfg = req["routing"]
    normalize_modes(cfg, old)
    check(cfg != old, "No routing changes.")
    # Drafts never enter the forwarding table, DHCP handler or controller
    # allowlist. Updating only drafts must not restart an active tunnel.
    if isinstance(cfg, dict) and set(cfg) in ({"ports", "routes"}, {"ports", "routes", "drafts"}) and all(
            json.dumps(cfg[k], sort_keys=True) == json.dumps(old[k], sort_keys=True) for k in ("ports", "routes")):
        check((op.ETC/"standalone").exists() and not (op.ETC/"ha-address").exists(),
              "Standalone appliance required.")
        validate_drafts(cfg.get("drafts", []))
        op.atomic(CONFIG, json.dumps(cfg).encode())
        snapshot()
        return "Drafts updated. Live routing is unchanged."
    validate_local(cfg)
    changed = {r["prefix"] for r in old["routes"] if r not in cfg["routes"]}
    changed.update(r["prefix"] for r in cfg["routes"] if r not in old["routes"])
    if changed and (STATE/"enrolment.json").exists():
        device = str(uuid.UUID(json.loads((STATE/"enrolment.json").read_bytes())["device_id"]))
        approved = sql("SELECT unnest(approved_routes) FROM devices WHERE id='"+device+"'")
        check(not changed.intersection(approved.splitlines()),
              "Withdraw the existing approval for this destination in gateway device settings first.")
    run("systemctl", "stop", UNIT, timeout=35)
    try:
        op.atomic(CONFIG,json.dumps(cfg).encode())
        if cfg["ports"]:
            run("systemctl","start",UNIT,timeout=50)
        else:
            sync_scopes(EMPTY)
        requested = {r["interface"] for r in active_routes(cfg) if r not in old["routes"]}
        leases = {p["name"] for p in cfg["ports"] if p["name"] in requested and dhcp(p)}
        if leases:
            for _ in range(30):
                ready = {p["name"] for p in inventory(cfg) if p["role"]=="Gateway" and p["addresses"]}
                if leases <= ready:
                    break
                time.sleep(0.5)
            else:
                raise Invalid("No compatible DHCP lease. Check the subnet and next hop.")
        if active_routes(cfg):
            for _ in range(24):
                if op.ok("ip", "-n", NS, "link", "show", "zt0"):
                    break
                time.sleep(0.5)
            else:
                raise Invalid("Gateway tunnel unavailable.")
        snapshot()
    except Exception as err:
        run("systemctl","stop",UNIT,timeout=35)
        op.atomic(CONFIG,json.dumps(old).encode())
        if old["ports"]:
            run("systemctl","start",UNIT,timeout=50)
        else:
            sync_scopes(EMPTY)
        why = str(err) if isinstance(err, Invalid) else "Could not start the gateway."
        raise Invalid(why + " Previous settings restored.") from None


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


def restore_link():
    if Path("/run/zt-gateway-owned").exists() and Path("/sys/class/net/"+HOST).exists():
        controller = str(ADDR(op.read(op.ETC/"directory-enabled")))
        run("ip","route","replace",REMOTE+"/32","dev",HOST,"src",controller)


def up():
    cfg = config()
    if not cfg["ports"]:
        return
    validate_local(cfg, starting=True)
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
    restore_link()
    ns("ip","addr","add",REMOTE+"/30","dev",LINK)
    ns("ip","link","set",LINK,"up")
    ns("ip","route","add",controller+"/32","via",GATEWAY,"dev",LINK)
    # Only allow traffic between the authenticated tunnel and its configured LAN.
    overlay = json.loads((op.STATE/"setup-plan.json").read_bytes())["overlay"]
    forward = forward_rules(cfg, routed_plan(cfg), overlay)
    ns("nft","-f","-",data=f"""table inet zt_gateway_guard {{
 chain input {{ type filter hook input priority -20; policy drop;
  iifname "lo" accept
  udp sport 67 udp dport 68 accept
  iifname "{LINK}" ip saddr {{ {controller}, {GATEWAY} }} ct state established,related accept
  iifname "{LINK}" ip saddr {controller} udp sport 3478 udp dport 41641 accept
  {reply_rules(cfg)}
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
        if not enabled(p):
            ns("ip","link","set",name,"down")
            continue
        if not dhcp(p):
            ns("ip","addr","add",p["address"],"dev",name)
        ns("ip","link","set",name,"up")
        if dhcp(p):
            run("systemctl","--no-block","start","zt-lease@"+name+".service")
    static = {p["name"] for p in cfg["ports"] if not dhcp(p)}
    for r in active_routes(cfg):
        if r["via"] and r["interface"] in static:
            ns("ip","route","add",r["prefix"],"via",r["via"],"dev",r["interface"],"proto","static")
    if not active_routes(cfg):
        sync_scopes(cfg)
        return
    STATE.mkdir(mode=0o700,exist_ok=True)
    if not (STATE/"enrolment.json").exists():
        pin = op.read(op.STATE/"device.pin")
        key = run("runuser","-u","zentrust","--","zt-controller","create-setup-key",
                  "--name","Appliance gateway","--hours","1")
        ns(NODE,"--state-dir",str(STATE),"enrol","--controller","https://"+GATEWAY+":8443",
           "--pin",pin,"--name","appliance-gateway","--setup-key-stdin",data=key+"\n",timeout=20)
    sync_scopes(cfg)


def serve():
    cfg=config()
    if not cfg["ports"]:
        return
    if not active_routes(cfg):
        os.execl("/usr/bin/sleep","sleep","infinity")
    args=[NODE,"--state-dir",str(STATE),"up","--tun-name","zt0","--no-local-candidates",
          "--relay-only","--port-mapping","off","--no-dns","--no-auto-update"]
    for row in active_routes(cfg):
        args.extend(["--advertise-route",row["prefix"]])
    os.environ["ZT_APPLIANCE_ROUTED"] = json.dumps(routed_plan(cfg), separators=(",", ":"))
    os.execvp("ip",["ip","netns","exec",NS]+args)


if __name__ == "__main__":
    {"up":up,"down":down,"serve":serve,"snapshot":snapshot}[sys.argv[1]]()
