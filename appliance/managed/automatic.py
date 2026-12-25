"""Directory enrollment for new standalone installs. Owner credentials stay local."""
import hashlib
import json
import secrets
import time
from pathlib import Path

import operations as op
import standalone

MODE = op.STATE / "cloud-mode"
KEY = op.STATE / "cloud-identity"
URL = "https://zentryc.com/zt-cloud/v1"


def configure():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    if not KEY.exists():
        op.atomic(KEY, secrets.token_bytes(32))
    seed = KEY.read_bytes()
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    cfg = dict(id=hashlib.sha256(public).hexdigest()[:32], public=public.hex(),
               key=seed.hex(), url=URL, standalone=True, mode="nat", cloud=True)
    if standalone.CONFIG.exists():
        op.require(json.loads(standalone.CONFIG.read_bytes()) == cfg, "Existing enrollment")
    else:
        op.atomic(op.ETC / "feed", (URL+"/feed/controller").encode())
        op.atomic(op.ETC / "channel", b"stable")
        op.atomic(op.ETC / "release.pub", (op.HERE / "stable.pub").read_bytes())
        op.atomic(standalone.MARKER, b"cloud-v1")
        op.atomic(standalone.CONFIG, json.dumps(cfg).encode())
    return cfg


def gateways(client,cfg,payload):
    """A failed region cannot overwrite the primary's plan or override revocation."""
    from concurrent.futures import ThreadPoolExecutor
    def pulse(url):
        start=time.monotonic()
        doc=None
        try:
            with client.request(dict(cfg,url=url,regional=url!=URL),"/pulse",payload) as response:
                reply=response.json()
            if reply["id"]==cfg["id"] and all(k in reply for k in
                    ("plan","status","started","until","networks","ready","clients","traffic","expires")):
                doc=reply
        except Exception:
            pass
        elapsed=int((time.monotonic()-start)*1000)
        return url,doc,elapsed
    cached=client.discovered(URL)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results={u:(v,ms) for u,v,ms in pool.map(pulse,[URL,*cached])}
        primary=results[URL][0]
        regions=cached
        if primary is not None:
            regions=primary.get("regions",[])
            if (primary["status"]!="Active" or not payload["online"] or
                not client.valid_regions(regions,URL) or any(not u.startswith("https://gw-") for u in regions)):
                regions=[]
            if regions!=cached:
                folder=Path("/run/zt-directory-public")
                folder.mkdir(mode=0o755,exist_ok=True)
                folder.chmod(0o755)
                op.atomic(folder/"gateways.json",json.dumps(regions).encode(),0o644)
                for u,v,ms in pool.map(pulse,[u for u in regions if u not in results]):
                    results[u]=(v,ms)
    rows=[]
    fallback=None
    for url in [URL,*regions]:
        doc,ms=results[url]
        live=bool(doc and doc["status"]=="Active" and doc["expires"]>time.time())
        rows.append(dict(host=url.split("/")[2],primary=url==URL,online=live,
                         latency_ms=ms if doc else None,ready=doc["ready"] if live else 0,
                         clients=doc["clients"] if live else 0,
                         **{k:doc[k] for k in ("busy","available","limit","capacity_rejections")
                            if live and type(doc.get(k)) is int}))
        if live and fallback is None:
            fallback=doc
    return primary or fallback,rows


def current_address(configured, ports, route):
    """The address devices reach this appliance on: the one chosen at setup while a port of
    the host has it, else the address of the port with the default route (a new DHCP lease)."""
    here = [a.split("/")[0] for p in ports if p["up"] for a in p["addresses"]]
    if configured in here or not here:
        return configured
    dev = next((r.get("dev") for r in route), None)
    return next((p["addresses"][0].split("/")[0] for p in ports
                 if p["name"] == dev and p["up"] and p["addresses"]), configured)


def address():
    configured = op.read(op.ETC / "directory-enabled")
    try:
        import local_access
        route = json.loads(op.output("ip", "-j", "-4", "route", "show", "default"))
        return current_address(configured, local_access.interfaces(), route)
    except Exception:
        return configured


def update(action, publish):
    op.require(MODE.exists() and not (op.ETC / "ha-address").exists(), "Standalone only")
    op.require(action in ("refresh-registration", "disconnect-controller", "heartbeat"), "Unknown action")
    cfg = configure()
    addr = address()
    view = json.loads(op.read(op.ETC / "directory-state.json", "{}"))
    if action == "disconnect-controller":
        op.atomic(MODE, b"paused")
        op.run("systemctl", "disable", "--now", standalone.LINK)
        publish(dict(view, cloud=True, connected=False, paused=True, ready=0, clients=0, networks=[]))
    elif action == "refresh-registration":
        op.atomic(MODE, b"enabled")
    online = op.read(MODE) == "enabled"
    if not online and action == "heartbeat":
        return
    client = op.edge()
    networks = op.output("runuser", "-u", "postgres", "--", "psql", "-XAt", "-d", "zentrust",
                         "-c", "SELECT id FROM mesh_networks WHERE discoverable ORDER BY id LIMIT 257").splitlines()
    version = client.version()
    payload = dict(public=cfg["public"], pin=op.read(op.STATE / "device.pin"),
                   networks=networks, version=version, online=online)
    try:
        doc,rows=gateways(client,cfg,payload)
        if not doc:
            publish(dict(view,cloud=True,address=addr,connected=False,paused=not online,
                         ready=0,clients=0,version=version,gateways=rows))
            return "No verified gateway lease. Retrying automatically."
    except Exception:
        publish(dict(view, cloud=True, address=addr, connected=False, paused=not online, ready=0,
                     version=version, clients=0))
        return "Waiting for Zentryc. Check DNS, time and outbound HTTPS. Retrying automatically." if online else "Disconnected locally. The remote lease will expire."
    active = online and doc["status"] == "Active"
    if active and not op.ok("systemctl", "is-active", "--quiet", standalone.LINK):
        op.run("systemctl", "enable", "--now", standalone.LINK)
    elif not active and op.ok("systemctl","is-active","--quiet",standalone.LINK):
        op.run("systemctl", "disable", "--now", standalone.LINK)
    if active:
        # A tunnel belongs to one gateway, so tunnels add up. A client can
        # have connections on several, so its largest count on any one is all
        # that is certain. The controller itself knows its devices exactly.
        doc["ready"]=sum(row["ready"] for row in rows)
        doc["clients"]=max((row["clients"] for row in rows),default=0)
        tunnels=("busy","available","limit","capacity_rejections")
        live=[row for row in rows if row["online"]]
        if live and all(type(row.get(k)) is int for row in live for k in tunnels):
            doc.update({k:sum(row[k] for row in live) for k in tunnels})
    state = standalone.context()
    state.update(enrolled=active, tenant=cfg["id"], tunnel=active, lease=doc["expires"])
    standalone.publish(state)
    publish(dict(cloud=True, connected=online, gateways=rows, address=addr, paused=not online,
                 seen=int(time.time()), version=version, requested=len(networks),
                 **{k:doc[k] for k in ("busy","available","limit","capacity_rejections")
                    if type(doc.get(k)) is int},
                 **{k:doc[k] for k in ("id","status","started","until","plan","networks","ready","clients","traffic")}))
    return "Zentryc registration checked." if online else "Cloud access paused. Reconnect to resume."
