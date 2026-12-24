"""Directory enrollment for new standalone installs. Owner credentials stay local."""
import hashlib
import json
import secrets
import time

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


def update(action, publish):
    op.require(MODE.exists() and not (op.ETC / "ha-address").exists(), "Standalone only")
    op.require(action in ("refresh-registration", "disconnect-controller", "heartbeat"), "Unknown action")
    cfg = configure()
    addr = op.read(op.ETC / "directory-enabled")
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
        with client.request(cfg, "/pulse", payload) as response:
            doc = response.json()
        op.require(doc["id"] == cfg["id"], "Unexpected tenant")
    except Exception:
        publish(dict(view, cloud=True, address=addr, connected=False, paused=not online, ready=0,
                     version=version, clients=0))
        return "Waiting for Zentryc. Check DNS, time and outbound HTTPS. Retrying automatically." if online else "Disconnected locally. The remote lease will expire."
    active = online and doc["status"] == "Active"
    if active and not op.ok("systemctl", "is-active", "--quiet", standalone.LINK):
        op.run("systemctl", "enable", "--now", standalone.LINK)
    elif not active and op.ok("systemctl","is-active","--quiet",standalone.LINK):
        op.run("systemctl", "disable", "--now", standalone.LINK)
    state = standalone.context()
    state.update(enrolled=active, tenant=cfg["id"], tunnel=active, lease=doc["expires"])
    standalone.publish(state)
    publish(dict(cloud=True, connected=online, address=addr, paused=not online,
                 seen=int(time.time()), version=version, requested=len(networks),
                 **{k:doc[k] for k in ("busy","available","limit","capacity_rejections")
                    if type(doc.get(k)) is int},
                 **{k:doc[k] for k in ("id","status","started","until","plan","networks","ready","clients","traffic")}))
    return "Zentryc registration checked." if online else "Cloud access paused. Reconnect to resume."
