#!/usr/bin/python3 -I
"""Apply only the leased IPv4 address, never DNS or routes from DHCP."""
import fcntl
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gateway as gw


def handle(event, env):
    iface = env["interface"]
    cfg = gw.config()
    ports = {p["name"]:p["mac"] for p in cfg["ports"] if gw.dhcp(p) and gw.enabled(p)}
    if iface not in ports or event not in ("bound","renew","deconfig","nak"):
        return
    links = {p["ifname"]:p for p in gw.links()}
    gw.check(links[iface]["address"] == ports[iface] and gw.LINK in links, "Unexpected interface.")
    own = [r for r in gw.active_routes(cfg) if r["interface"] == iface and r["via"]]

    def clear():
        for r in own:
            gw.op.ok("ip","route","del",r["prefix"],"dev",iface)
        gw.run("ip","-4","addr","flush","dev",iface)

    if event in ("deconfig", "nak"):
        clear()
        return
    leases = {name:a["local"]+"/"+str(a["prefixlen"]) for name, link in links.items()
              if name in ports for a in link.get("addr_info",[]) if a["family"]=="inet"}
    try:
        new = str(gw.ip.IPv4Interface(env["ip"]+"/"+env["subnet"]))
        lifetime = int(env["lease"])
        gw.check(0 < lifetime <= 0xffffffff, "Invalid DHCP lifetime.")
        protected = [gw.NET(n) for n in json.loads(gw.LEASE_LIMITS.read_bytes())]
        gw.validate(cfg, {p["name"]:p["mac"] for p in cfg["ports"]}, protected, {**leases, iface:new})
        if leases.get(iface) != new:
            clear()
        duration = "forever" if lifetime == 0xffffffff else str(lifetime)
        gw.run("ip","addr","replace",new,"dev",iface,"valid_lft",duration,"preferred_lft",duration)
        for r in own:
            gw.run("ip","route","replace",r["prefix"],"via",r["via"],"dev",iface,"proto","static")
    except Exception:
        clear()
        raise


if __name__ == "__main__":
    with gw.LEASE_LIMITS.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        handle(sys.argv[1], os.environ)
