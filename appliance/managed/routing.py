"""Optional fenced two-port IPv4 router. All forwarding occurs in a dedicated netns."""

import ipaddress
import json
import os
import re
import shutil
import subprocess as sp
import sys
from pathlib import Path

CONFIG = Path("/etc/zentrust/routing.json")
RUN = Path("/run/zt-routing")
NS = "zt-routing"
PORTS = ("ztwest", "zteast")
NETWORK = ipaddress.IPv4Network
PRIVATE = tuple(map(NETWORK, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, data=None):
    return sp.run(
        args, input=data, stdout=sp.PIPE, text=True, check=True, timeout=12
    ).stdout.strip()


def ns(*args, **kwargs):
    return run("ip", "netns", "exec", NS, *args, **kwargs)


def networks(device=None):
    args = ["ip", "-j", "-4", "addr", "show"]
    if device:
        args.extend(["dev", device])
    return [
        NETWORK(f"{a['local']}/{a['prefixlen']}", strict=False)
        for row in json.loads(run(*args))
        for a in row["addr_info"]
    ]


def validate(cfg, protected):
    require(
        set(cfg) == {"ports", "tcp", "udp", "icmp"} and set(cfg["ports"]) == set(PORTS),
        "Expected exactly two data ports",
    )
    require(isinstance(cfg["icmp"], bool), "Invalid echo policy")
    for kind in ("tcp", "udp"):
        ports = cfg[kind]
        require(
            isinstance(ports, list)
            and len(ports) <= 32
            and all(type(p) is int and 1 <= p <= 65535 for p in ports),
            "Invalid service ports",
        )
    reserved = list(protected)
    for name in PORTS:
        p = cfg["ports"][name]
        mode = p["mode"]
        require(mode in ("static", "ospf", "bgp"), "Unknown protocol")
        fields = {"mode", "mac", "address", "peer", "learn", "static"}
        if mode == "bgp":
            fields.update(("local_as", "remote_as"))
            require(
                all(
                    type(p[k]) is int and 64512 <= p[k] <= 65534
                    for k in ("local_as", "remote_as")
                )
                and p["local_as"] != p["remote_as"],
                "Use distinct private ASNs",
            )
        require(
            set(p) == fields
            and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", p["mac"]),
            "Invalid port configuration",
        )
        iface = ipaddress.IPv4Interface(p["address"])
        peer = ipaddress.IPv4Address(p["peer"])
        require(
            str(iface) == p["address"]
            and iface.network.prefixlen == 30
            and peer in iface.network.hosts()
            and iface.ip in iface.network.hosts()
            and peer != iface.ip,
            "Use distinct ends of a /30",
        )
        require(
            all(
                isinstance(p[k], list) and len(p[k]) <= 16 for k in ("learn", "static")
            ),
            "Too many prefixes",
        )
        require(mode != "static" or not p["learn"], "Static port cannot learn routes")
        for net in [iface.network] + [NETWORK(n) for n in p["learn"] + p["static"]]:
            require(
                net.prefixlen >= 16 and any(net.subnet_of(r) for r in PRIVATE),
                "Only narrow private IPv4 prefixes allowed",
            )
            require(
                not any(net.overlaps(r) for r in reserved),
                "Overlapping or protected networks",
            )
            reserved.append(net)
    require(
        len({p["mac"] for p in cfg["ports"].values()}) == 2,
        "Duplicate hardware address",
    )


def credentials(cfg):
    auth = CONFIG.with_name("routing-auth.json")
    if not any(p["mode"] != "static" for p in cfg["ports"].values()):
        return {}
    require(
        auth.is_file()
        and not auth.is_symlink()
        and auth.stat().st_uid == 0
        and auth.stat().st_mode & 0o077 == 0,
        "Missing private routing credentials",
    )
    keys = json.loads(auth.read_bytes())
    for name, port in cfg["ports"].items():
        if port["mode"] != "static":
            require(
                re.fullmatch("[A-Za-z0-9_-]{32,64}", keys.get(name, "")),
                "Invalid peer credential",
            )
    require(len(set(keys.values())) == len(keys), "Use independent peer keys")
    return keys


def rules(cfg, keys=None):
    if keys is None:
        keys = credentials(cfg)
    ports = cfg["ports"]

    def permit(prefixes):
        return "none" if not prefixes else "where net ~ [ " + ", ".join(prefixes) + " ]"

    left = ipaddress.IPv4Interface(ports[PORTS[0]]["address"]).ip
    bird = [
        f"router id {left};",
        "protocol device { scan time 2; }",
        "protocol kernel fib4 { scan time 2; ipv4 { import none; export all; }; }",
    ]
    static = []
    inbound = []
    forward = []
    for name, opposite in (PORTS, PORTS[::-1]):
        p = ports[name]
        q = ports[opposite]
        local = ipaddress.IPv4Interface(p["address"]).ip
        peer = p["peer"]
        static.extend(f"route {route} via {peer};" for route in p["static"])
        channel = f"ipv4 {{ import {permit(p['learn'])}; export {permit(q['static'] + q['learn'])}; }};"
        source = f'iifname "{name}" ip saddr {peer}'
        if p["mode"] == "ospf":
            auth = f'authentication cryptographic; password "{keys[name]}" {{ id 1; algorithm hmac sha256; }};'
            bird.append(
                f'protocol ospf v2 {name} {{ {channel} area 0 {{ interface "{name}" {{ type ptp; {auth} hello 1; dead 4; retransmit 2; wait 4; }}; }}; }}'
            )
            inbound.append(
                f"{source} ip daddr {{ {local}, 224.0.0.5, 224.0.0.6 }} ip protocol ospf accept"
            )
        if p["mode"] == "bgp":
            bird.append(
                f'protocol bgp {name} {{ local {local} as {p["local_as"]}; neighbor {peer} as {p["remote_as"]}; password "{keys[name]}"; hold time 9; keepalive time 3; connect retry time 2; startup hold time 10; {channel} }}'
            )
            inbound.append(f"{source} ip daddr {local} tcp dport 179 accept")
        src = ", ".join([peer] + p["static"] + p["learn"])
        dst = ", ".join([q["peer"]] + q["static"] + q["learn"])
        match = f'iifname "{name}" oifname "{opposite}" ip saddr {{ {src} }} ip daddr {{ {dst} }}'
        if cfg["icmp"]:
            forward.append(f"{match} icmp type echo-request counter accept")
        for proto in ("tcp", "udp"):
            if cfg[proto]:
                services = ", ".join(map(str, cfg[proto]))
                forward.append(f"{match} {proto} dport {{ {services} }} counter accept")
    if static:
        bird.append("protocol static fixed4 { ipv4; " + " ".join(static) + " }")
    nft = (
        """table inet zt_transit {
 chain input {
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  ct state established,related accept
  """
        + "\n  ".join(inbound)
        + """
  counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  ct state invalid drop
  ct state established,related counter accept
  """
        + "\n  ".join(forward)
        + """
  counter drop
 }
}
"""
    )
    return "\n".join(bird) + "\n", nft


def check():
    require(
        CONFIG.stat().st_uid == 0
        and CONFIG.stat().st_mode & 0o022 == 0
        and not CONFIG.is_symlink(),
        "Configuration must be owned by root",
    )
    cfg = json.loads(CONFIG.read_bytes())
    denied = networks()
    vip = Path("/etc/zentrust/ha-address")
    if vip.exists():
        denied.append(ipaddress.IPv4Interface(vip.read_text().split()[1]).network)
    validate(cfg, denied)
    credentials(cfg)
    return cfg


def start():
    cfg = check()
    require(
        Path("/run/zt-ha-active").is_file()
        and Path("/etc/zentrust/ha-address").is_file(),
        "No external HA grant",
    )
    require(
        run(
            "runuser",
            "-u",
            "postgres",
            "--",
            "psql",
            "-XAt",
            "-c",
            "select pg_is_in_recovery()",
        )
        == "f",
        "Standby is fenced",
    )
    dev, addr = Path("/etc/zentrust/ha-address").read_text().split()
    require(
        any(
            ipaddress.IPv4Interface(addr).ip == ipaddress.IPv4Address(a["local"])
            for r in json.loads(run("ip", "-j", "-4", "addr", "show", "dev", dev))
            for a in r["addr_info"]
        ),
        "Missing active address",
    )
    require(not Path("/run/netns", NS).exists(), "Router already present")
    for name in PORTS:
        require(
            Path("/sys/class/net", name, "address").read_text().strip()
            == cfg["ports"][name]["mac"]
            and not networks(name),
            "Unexpected data interface",
        )
    bird, nft = rules(cfg)
    RUN.mkdir(mode=0o755, exist_ok=True)
    with (RUN / "bird.conf").open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(bird)
    shutil.chown(RUN / "bird.conf", "root", "bird")
    (RUN / "bird.conf").chmod(0o640)
    (RUN / "control").mkdir(mode=0o750, exist_ok=True)
    shutil.chown(RUN / "control", "bird", "bird")
    run("bird", "-p", "-c", RUN / "bird.conf")
    run("ip", "netns", "add", NS)
    (RUN / "owned").touch()
    ns("sysctl", "-qw", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.disable_ipv6=1")
    ns("nft", "-f", "-", data=nft)
    run("ip", "-n", NS, "link", "set", "lo", "up")
    for name in PORTS:
        run("ip", "link", "set", name, "netns", NS)
        run("ip", "-n", NS, "link", "set", name, "up")
        address = cfg["ports"][name]["address"]
        ns(
            "arping",
            "-q",
            "-D",
            "-c",
            "1",
            "-w",
            "2",
            "-I",
            name,
            address.split("/")[0],
        )
        run("ip", "-n", NS, "addr", "add", address, "dev", name)
        ns("arping", "-q", "-U", "-c", "1", "-I", name, address.split("/")[0])
    ns("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.send_redirects=0")
    for name in PORTS:
        ns(
            "sysctl",
            "-qw",
            f"net.ipv4.conf.{name}.send_redirects=0",
            f"net.ipv4.conf.{name}.accept_redirects=0",
        )
    os.execvp(
        "ip",
        [
            "ip",
            "netns",
            "exec",
            NS,
            "bird",
            "-f",
            "-u",
            "bird",
            "-g",
            "bird",
            "-s",
            str(RUN / "control/bird.ctl"),
            "-P",
            str(RUN / "control/bird.pid"),
            "-c",
            str(RUN / "bird.conf"),
        ],
    )


def stop():
    if not (RUN / "owned").exists() or not Path("/run/netns", NS).exists():
        return
    ns("sysctl", "-qw", "net.ipv4.ip_forward=0")
    names = {n["ifname"] for n in json.loads(run("ip", "-n", NS, "-j", "link"))}
    for name in PORTS:
        if name in names:
            run("ip", "-n", NS, "link", "set", name, "down")
            run("ip", "-n", NS, "addr", "flush", "dev", name)
            run("ip", "-n", NS, "link", "set", name, "netns", "1")
    run("ip", "netns", "del", NS)
    (RUN / "owned").unlink(missing_ok=True)


if __name__ == "__main__":
    {"start": start, "stop": stop, "check": check}[sys.argv[1]]()
