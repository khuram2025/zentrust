#!/usr/bin/env python3
"""Tests of the packaged Linux programs on one machine, for a release.

  sudo lab/linux-lab.py upgrade  --pg BIN --new DIR --old DIR [DIR ...]
  sudo lab/linux-lab.py gateways --pg BIN --new DIR

DIR holds one zentrust-controller and one zentrust-node package, BIN the
PostgreSQL programs (pg_config --bindir). The packages are unpacked, not
installed. Everything runs in network namespaces called zl-*, with a
throwaway PostgreSQL that listens on a socket in a private folder, and is
removed at the end. Nothing leaves the machine and no service is touched.

upgrade: an OLD controller with OLD clients is given networks, rules, health
  and routes. The NEW controller takes over its database: what was stored is
  unchanged, the OLD clients come back by themselves and keep their traffic,
  a restart works, NEW clients take over the OLD clients' state, the OLD
  controller refuses the upgraded database, and the dump taken before the
  upgrade still runs the OLD one.

gateways: two gateways reach the same site. The preferred one checks a
  target behind the route and loses its LAN in several ways; traffic has to
  move to the other and back. The preferred gateway also has a mesh route
  to the site through the other one, which must not hide the failure.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time

PREFIX = "zl-"
CONTROLLER = "203.0.113.10"
SITE, WIDE, TARGET = "10.50.0.0/24", "10.50.0.0/16", "10.50.0.9"
# two gateways, a client elsewhere and a server on the site that also runs the client
HOSTS = {"g1": 21, "g2": 22, "c": 23, "s": 24}


def log(text):
    print(f"[lab {time.strftime('%H:%M:%S')}] {text}", flush=True)


def need(ok, what):
    if not ok:
        raise RuntimeError(what)


def run(*args, data=None, check=True, **kw):
    r = sp.run([str(a) for a in args], input=data, capture_output=True, text=True, timeout=120, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(str(a) for a in args[:6])}: {r.returncode} {(r.stderr or r.stdout)[-600:]}")
    return r


def wait(what, test, secs=60, every=0.5):
    """Seconds until `test` holds."""
    start = time.monotonic()
    while True:
        last = None
        try:
            last = test()
            if last:
                return round(time.monotonic() - start, 1)
        except (RuntimeError, OSError, ValueError, KeyError, TypeError) as e:
            last = e
        if time.monotonic() - start > secs:
            raise RuntimeError(f"no {what} within {secs} s ({str(last)[:300]})")
        time.sleep(every)


def ns(name, *args, **kw):
    return run("ip", "netns", "exec", PREFIX + name, *args, **kw)


class Release:
    """The programs of one version, unpacked from its packages."""

    def __init__(self, folder, work):
        self.dir = Path(work) / ("release" + str(Path(folder).resolve()).replace("/", "-"))
        for kind in ("controller", "node"):
            found = sorted(Path(folder).glob(f"zentrust-{kind}_*_amd64.deb"))
            need(len(found) == 1, f"one {kind} package in {folder}, found {len(found)}")
            (self.dir / kind).mkdir(parents=True)
            run("dpkg-deb", "-x", found[0], self.dir / kind)
        self.version = run("dpkg-deb", "-f", found[0], "Version").stdout.strip()
        self.ctl = self.dir / "controller/usr/bin/zt-controller"
        self.node = self.dir / "node/usr/bin/zt-node"
        self.console = self.dir / "controller/usr/share/zentrust/console"


class Postgres:
    """A throwaway server reached through a socket in a private folder."""

    def __init__(self, bindir, work):
        self.bin, self.dir = Path(bindir), Path(work) / "pg"
        self.user = os.environ.get("SUDO_USER", "nobody")
        self.dir.mkdir()
        shutil.chown(self.dir, self.user)
        self.dir.chmod(0o700)
        self.tool("initdb", "-D", self.dir / "data", "-U", "lab", "-E", "UTF8", "--locale=C", "-A", "trust")
        self.tool("pg_ctl", "-D", self.dir / "data", "-w", "-l", self.dir / "log", "-o",
                  f"-c listen_addresses='' -k {self.dir} -c fsync=off", "start")

    def tool(self, name, *args, **kw):
        if name == "pg_ctl":  # the server keeps its output open
            r = sp.run(["runuser", "-u", self.user, "--", str(self.bin / name), *map(str, args)],
                       stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=60, cwd="/")
            return need(r.returncode == 0, f"pg_ctl {r.returncode}")
        return run("runuser", "-u", self.user, "--", self.bin / name, *args, cwd="/", **kw)

    def sql(self, db, query):
        return self.tool("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-h", self.dir, "-U", "lab", "-d", db,
                         data=query).stdout.strip()

    def create(self, db):
        self.sql("postgres", f"DROP DATABASE IF EXISTS {db} WITH (FORCE);")
        self.sql("postgres", f"CREATE DATABASE {db};")

    def url(self, db):
        return f"postgres://lab@localhost/{db}?host={self.dir}"

    def rows(self, db):
        """Every row of every table."""
        tables = self.sql(db, "SELECT table_name FROM information_schema.tables "
                              "WHERE table_schema = 'public' ORDER BY 1;").splitlines()
        return {t: [json.loads(r) for r in self.sql(db, f'SELECT to_jsonb(t) FROM "{t}" t;').splitlines()]
                for t in tables}

    def stop(self):
        self.tool("pg_ctl", "-D", self.dir / "data", "-w", "-m", "immediate", "stop")


class Lab:
    def __init__(self, work, pg):
        self.work, self.pg, self.procs = Path(work), pg, {}
        self.password = secrets.token_urlsafe(18)
        self.cookie = None

    # ---- the network -------------------------------------------------------

    def topology(self):
        self.down()
        for n in ("net", "ctl", "site", "t", *HOSTS):
            run("ip", "netns", "add", PREFIX + n)
            ns(n, "ip", "link", "set", "lo", "up")
        for n in ("net", "site"):
            ns(n, "ip", "link", "add", "br0", "type", "bridge")
            ns(n, "ip", "link", "set", "br0", "up")
        ns("net", "ip", "addr", "add", "203.0.113.1/24", "dev", "br0")
        self.cable("ctl", "eth0", f"{CONTROLLER}/24", "net")
        self.cable("t", "lan", f"{TARGET}/24", "site")
        for n, last in HOSTS.items():
            self.cable(n, "eth0", f"203.0.113.{last}/24", "net")
            ns(n, "ip", "route", "add", "default", "via", "203.0.113.1")
            if n != "c":
                self.cable(n, "lan", f"10.50.0.{last}/24", "site")
        # says which gateway a connection came through: they hide the source
        self.start("target", "t", sys.executable, "-I", "-c", (
            "import socket\ns=socket.create_server(('0.0.0.0',8080))\n"
            "while True:\n c,a=s.accept(); c.sendall(a[0].encode()); c.close()"))

    @staticmethod
    def cable(host, port, address, switch):
        run("ip", "link", "add", port, "netns", PREFIX + host, "type", "veth",
            "peer", "name", host, "netns", PREFIX + switch)
        ns(switch, "ip", "link", "set", "dev", host, "master", "br0", "up")
        ns(host, "ip", "addr", "add", address, "dev", port)
        ns(host, "ip", "link", "set", port, "up")

    # ---- programs ------------------------------------------------------------

    def start(self, name, host, *args):
        out = open(self.work / f"{name}.log", "ab")
        self.procs[name] = sp.Popen(["ip", "netns", "exec", PREFIX + host, *map(str, args)],
                                    stdin=sp.DEVNULL, stdout=out, stderr=out)
        out.close()

    def stop(self, name, how=signal.SIGTERM):
        p = self.procs.pop(name, None)
        if p and p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.send_signal(how)
            try:
                p.wait(20)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()

    def down(self):
        for name in list(self.procs):
            self.stop(name, signal.SIGKILL)
        for n in ("net", "ctl", "site", "t", *HOSTS):
            run("ip", "netns", "del", PREFIX + n, check=False)

    def explain(self):
        """Leaves what the network looked like at a failure in the logs."""
        with open(self.work / "state.log", "w") as out:
            for n in HOSTS:
                for cmd in ("ip addr", "ip route show table all", "nft list ruleset", f"cat {self.work}/{n}.json"):
                    out.write(f"\n== {n}: {cmd}\n{ns(n, *cmd.split(), check=False).stdout}")

    def tail(self, name):
        path = self.work / f"{name}.log"
        return path.read_text(errors="replace")[-1500:] if path.exists() else ""

    # ---- the controller --------------------------------------------------------

    def cli(self, release, db, *args, data=None):
        return run(release.ctl, "--database-url", self.pg.url(db), *args, data=data).stdout.strip()

    def serve(self, release, db):
        self.start("controller", "ctl", release.ctl, "--database-url", self.pg.url(db), "serve",
                   "--state-dir", self.work / "ctl", "--device-listen", f"{CONTROLLER}:8443",
                   "--admin-listen", "127.0.0.1:9443", "--edge-listen", f"{CONTROLLER}:3478",
                   "--name", CONTROLLER, "--console-dir", release.console)

        def up():
            need(self.procs["controller"].poll() is None, "the controller stopped: " + self.tail("controller")[-500:])
            return ns("ctl", "curl", "-sk", "-m", "5", "-o", "/dev/null", "https://127.0.0.1:9443/api/me", check=False).returncode == 0
        try:
            return wait("answer of the controller", up, 40)
        except RuntimeError:
            log(self.tail("controller"))
            raise

    def call(self, method, path, body=None, raw=False):
        head = ["-H", "x-zentrust: 1", "-H", "content-type: application/json"]
        if self.cookie:
            head += ["-H", f"cookie: {self.cookie}"]
        send = ["--data-binary", "@-"] if body is not None else []
        where = path if raw else "/api" + path
        r = ns("ctl", "curl", "-sk", "-m", "20", "-i", "-X", method, *head, *send,
               f"https://127.0.0.1:9443{where}", data=None if body is None else json.dumps(body))
        top, _, text = r.stdout.partition("\n\n")
        lines = top.splitlines()
        for line in lines:
            if line.lower().startswith("set-cookie:"):
                self.cookie = line.split(":", 1)[1].split(";")[0].strip()
        status = int(lines[0].split()[1])
        try:
            return status, json.loads(text) if text and not raw else text
        except ValueError:
            return status, text

    def ok(self, method, path, body=None):
        status, value = self.call(method, path, body)
        need(status < 300, f"{method} {path}: {status} {value}")
        return value

    def login(self):
        self.cookie = None
        self.ok("POST", "/login", {"username": "owner", "password": self.password})

    # ---- clients -----------------------------------------------------------------

    def enrol(self, release, host, pin, key):
        ns(host, release.node, "--state-dir", self.work / host, "enrol", "--controller",
           f"https://{CONTROLLER}:8443", "--pin", pin, "--setup-key", key, "--name", host)

    def node(self, release, host, *args):
        (self.work / f"{host}.json").unlink(missing_ok=True)
        self.start(host, host, release.node, "--state-dir", self.work / host, "--control-socket",
                   self.work / f"{host}.sock", "up", "--status-file", self.work / f"{host}.json",
                   "--no-dns", "--no-auto-update", "--port-mapping", "off", *args)

    def status(self, host):
        return json.loads((self.work / f"{host}.json").read_text())

    def device(self, name):
        found = self.ok("GET", "/devices")
        need(any(d["name"] == name for d in found or []), f"no device {name}: {[d['name'] for d in found or []]}")
        return next(d for d in found if d["name"] == name)

    def ping(self, src, dst):
        ip = self.addresses[dst]
        return ns(src, "ping", "-n", "-q", "-c", "2", "-i", "0.2", "-W", "1", ip, check=False).returncode == 0

    def through(self, src="c"):
        """The gateway a new connection from `src` to the target uses."""
        r = ns(src, sys.executable, "-I", "-c",
               f"import socket; print(socket.create_connection(('{TARGET}',8080),2).recv(64).decode())", check=False)
        last = r.stdout.strip().rpartition(".")[2]
        return next((n for n, x in HOSTS.items() if str(x) == last), None)

    def mesh(self, release, db, advertise):
        """A new database with an owner, enrolled clients and rules."""
        self.topology()
        self.pg.create(db)
        shutil.rmtree(self.work / "ctl", ignore_errors=True)
        pin = run(release.ctl, "pin", "--state-dir", self.work / "ctl", "--name", CONTROLLER).stdout.strip()
        self.serve(release, db)
        self.cli(release, db, "create-user", "--username", "owner", "--role", "owner", data=self.password + "\n")
        self.cli(release, db, "set-console-mfa", "off")
        self.login()
        key = self.cli(release, db, "create-setup-key", "--name", "lab", "--tag", "lab", "--reusable")
        for host in HOSTS:
            shutil.rmtree(self.work / host, ignore_errors=True)
            self.enrol(release, host, pin, key)
        rule = {"name": "lab", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["any"], "action": "allow"}
        self.ok("POST", "/rules", rule)
        self.ok("POST", "/rules", dict(rule, name="site", dst=[f"net:{SITE}", f"net:{WIDE}"]))
        self.flags = {h: [x for r in advertise.get(h, []) for x in ("--advertise-route", r)] for h in HOSTS}
        for host in HOSTS:
            self.node(release, host, *self.flags[host])
        self.addresses = {h: self.device(h)["ip"] for h in HOSTS}
        for host, routes in advertise.items():
            wait(f"route offer of {host}", lambda h=host, r=routes: set(self.device(h)["advertised_routes"]) == set(r))
            self.ok("PUT", f"/devices/{self.device(host)['id']}/routes", {"approved": routes})
        wait("first ping", lambda: self.ping("c", "g1") and self.ping("c", "g2"), 60)

    def settle(self, host="g1", **settings):
        self.ok("PUT", "/routes/settings", {"gateway": self.device(host)["id"], "prefix": SITE, **settings})


# ---- upgrade ---------------------------------------------------------------------

def differences(before, after):
    """What a database upgrade did to the rows that were there."""
    out = []
    for table, rows in before.items():
        if table == "_sqlx_migrations":
            continue
        if table not in after:
            out.append(f"{table}: gone")
            continue
        columns = set(rows[0]) if rows else set()
        left = [{k: v for k, v in r.items() if k in columns} for r in after[table]]
        for r in rows:
            if r in left:
                left.remove(r)
            else:
                name = r.get("name") or r.get("key") or r.get("id") or ""
                out.append(f"{table}: changed or gone: {str(name)[:60]}")
        if left:
            out.append(f"{table}: {len(left)} added")
    return out


def applied(pg, db):
    return dict(line.split("|") for line in
                pg.sql(db, "SELECT version, encode(checksum, 'hex') FROM _sqlx_migrations ORDER BY 1;").splitlines())


def seed(lab, release):
    """Stored settings of every kind the old version has."""
    red = lab.ok("POST", "/networks", {"name": "Red", "description": "kept"})["id"]
    for host in HOSTS:
        lab.cli(release, "zl", "approve-member", "--network", red, "--device", lab.device(host)["id"])
    lab.ok("POST", "/posture-checks", {"name": "disk", "spec": {"kind": "disk_encryption"}})
    lab.ok("POST", "/groups", {"name": "staff"})
    lab.ok("POST", "/rules", {"name": "needs disk", "src": ["group:staff"], "dst": ["tag:lab"], "ports": ["tcp:22"],
                              "action": "allow", "require_posture": ["disk"], "enabled": False})
    status, profile = lab.call("POST", "/health-profiles", {
        "name": "Laptops", "checks": [{"check": "disk", "severity": "warning", "grace_minutes": 60}]})
    if status < 300:  # since 0.0.54
        lab.ok("PUT", f"/networks/{red}/health", {"profile_id": profile["id"], "on_unhealthy": "warn"})
        lab.ok("POST", "/rules", {"name": "in red", "network": red, "src": [f"network:{red}"], "min_health": "at_risk",
                                  "dst": [f"network:{red}"], "ports": ["tcp:443"], "action": "allow", "log": True})
        lab.settle(priority=10)
    return red


def own_lan(lab, hosts=("g1", "g2", "s")):
    """The machines on the site whose own route to it is gone."""
    return [h for h in hosts if not ns(h, "ip", "route", "show", SITE, "dev", "lan").stdout.strip()]


def upgrade(lab, new, olds):
    mended = set()

    def site_by_old_clients():
        """Up to 0.0.55 a client could take a machine's route to its own LAN
        away. That is not what this test is about, so it is put back."""
        for host in own_lan(lab):
            mended.add(host)
            ns(host, "ip", "route", "replace", SITE, "dev", "lan", "src", f"10.50.0.{HOSTS[host]}")
        return lab.through()

    for old in olds:
        mended.clear()
        log(f"== upgrade {old.version} to {new.version}")
        lab.mesh(old, "zl", {"g1": [SITE], "g2": [SITE]})
        red = seed(lab, old)
        wait("connection to the site", site_by_old_clients)
        views = {p: lab.ok("GET", p) for p in ("/rules", "/networks", "/posture-checks", "/users", "/groups")}
        lab.stop("controller")
        for host in HOSTS:  # the clients wait while the databases are compared
            lab.procs[host].send_signal(signal.SIGSTOP)
        before, had = lab.pg.rows("zl"), applied(lab.pg, "zl")
        dump = lab.pg.dir / "before.dump"
        lab.pg.tool("pg_dump", "-h", lab.pg.dir, "-U", "lab", "-Fc", "-f", dump, "zl")

        lab.serve(new, "zl")
        lab.stop("controller")
        after, has = lab.pg.rows("zl"), applied(lab.pg, "zl")
        need(all(has.get(v) == c for v, c in had.items()), "an applied migration changed")
        changed = differences(before, after)
        log(f"database {max(map(int, had))} to {max(map(int, has))}: {len(before)} to {len(after)} tables, "
            f"{sum(map(len, before.values()))} rows checked, differences: {changed or 'none'}")
        need(not [c for c in changed if "gone" in c], "stored data changed")

        lab.serve(new, "zl")
        for host in HOSTS:
            lab.procs[host].send_signal(signal.SIGCONT)
        secs = wait("return of the old clients", lambda: all(lab.ok("GET", "/devices") and lab.device(h)["online"]
                                                               for h in HOSTS), 90)
        lab.login()
        for path, was in views.items():
            now = lab.ok("GET", path)
            need(len(now) == len(was), f"{path}: {len(was)} before, {len(now)} after")
            for a, b in zip(was, now):
                lost = {k for k in a if k in b and a[k] != b[k]} if isinstance(a, dict) else set()
                need(not lost, f"{path}: {lost} changed")
        need(lab.call("GET", "/", raw=True)[0] == 200, "the console does not load")
        need("Red" in json.dumps(lab.ok("GET", f"/networks/{red}")), "the network is not readable")
        lab.cli(new, "zl", "verify-audit")
        ping = wait("ping between old clients", lambda: lab.ping("c", "g1") and lab.ping("g2", "c"), 60)
        site = wait("connection to the site", site_by_old_clients, 60)
        log(f"old clients back after {secs} s, ping after {ping} s, site after {site} s; signed in with the old password")

        lab.stop("controller")
        lab.serve(new, "zl")
        wait("return after a restart", lambda: all(lab.device(h)["online"] for h in HOSTS), 90)
        lab.ok("POST", "/rules", {"name": "after", "src": ["tag:lab"], "dst": ["tag:lab"], "ports": ["tcp:80"], "action": "allow"})
        for host in HOSTS:
            lab.stop(host)
        site_by_old_clients()  # what they took stays gone after they stop
        log(f"own LAN route taken by the {old.version} clients, put back for the test: {sorted(mended) or 'none'}")
        for host in HOSTS:
            lab.node(new, host, *lab.flags[host])
        wait("return of the updated clients", lambda: all(
            lab.device(h)["online"] and lab.device(h)["client_version"].startswith(new.version.split("-")[0]) for h in HOSTS), 90)
        wait("ping between updated clients", lambda: lab.ping("c", "g1") and lab.ping("c", "g2"), 60)
        wait("connection to the site", lab.through, 60)
        need(not own_lan(lab), f"the updated client took the route to their own LAN from {own_lan(lab)}")
        log("restarted, changed a rule, and the clients took the new version with their identity")

        for host in HOSTS:
            lab.stop(host)
        lab.stop("controller")
        if max(map(int, has)) > max(map(int, had)):
            r = run("ip", "netns", "exec", PREFIX + "ctl", old.ctl, "--database-url", lab.pg.url("zl"), "serve",
                    "--state-dir", lab.work / "ctl", "--device-listen", f"{CONTROLLER}:8443", "--admin-listen",
                    "127.0.0.1:9443", "--edge-listen", f"{CONTROLLER}:3478", "--name", CONTROLLER,
                    "--console-dir", old.console, check=False)
            need(r.returncode and "newer controller" in r.stderr + r.stdout, f"no refusal: {(r.stderr + r.stdout)[-300:]}")
            log("the old controller refuses the upgraded database")
        lab.pg.create("zlback")
        lab.pg.tool("pg_restore", "-h", lab.pg.dir, "-U", "lab", "-d", "zlback", dump)
        lab.serve(old, "zlback")
        lab.login()
        for host in HOSTS:
            lab.node(old, host, *lab.flags[host])
        wait("ping after going back", lambda: lab.ping("c", "g1"), 90)
        lab.stop("controller")
        log(f"PASS upgrade {old.version}: the dump from before the upgrade runs the old version again")


# ---- gateways --------------------------------------------------------------------

def gateways(lab, new):
    log(f"== gateway checks with {new.version}")
    lab.mesh(new, "zl", {"g1": [SITE], "g2": [SITE, WIDE]})

    def route(host="g1"):
        gw = lab.device(host)["id"]
        return next(r for r in lab.ok("GET", "/routes")["routes"] if r["gateway"] == gw and r["destination"] == SITE)

    def moves(to, secs=75):
        took = wait(f"traffic through {to}", lambda: lab.through() == to, secs)
        need(all(lab.through() == to for _ in range(3)), f"traffic does not stay on {to}")
        return took

    lab.settle(priority=10, check={"address": TARGET})
    wait("first check", lambda: (route().get("check") or {}).get("state") == "ok", 45)
    moves("g1")
    need(not own_lan(lab), f"the client took the route to their own LAN from {own_lan(lab)}")
    mesh_route = [r for r in ns("g1", "ip", "route", "show", "table", "all").stdout.splitlines() if "10.50." in r and "zt" in r]
    log(f"traffic through g1; its own mesh route to the site: {mesh_route or 'none'}")
    need(mesh_route, "g1 has no mesh route to the site, so the test would prove nothing")

    def breaks(name, damage, repair, target="ping"):
        log(f"-- {name}")
        damage()
        # the way round exists: without its own network the gateway reaches the target through g2
        took = moves("g2")
        r = route()
        need(r["check"]["state"] == "failing", f"check says {r['check']}")
        need(lab.device("g1")["online"], "g1 should stay connected")
        log(f"traffic moved to g2 after {took} s; g1 connected, route {r['live']}: {r['reason']}")
        repair()
        took = moves("g1", 150)
        need(route()["check"]["state"] == "ok", "the check did not recover")
        log(f"traffic back on g1 {took} s after the repair ({target})")

    def port_down():
        ns("g1", "ip", "link", "set", "lan", "down")
        around = ns("g1", "ip", "route", "get", TARGET).stdout.split("\n")[0]
        need("zt" in around, "the detour through the mesh does not exist, so the test would prove nothing")
        # g2's address on the site was the path to g2: the tunnel's own packets now
        # have that same route, and must not go round in it
        secs = wait("way round for g1", lambda: lab.through("g1") == "g2", 25)
        sent = sum(p["tx_bytes"] for p in lab.status("g1")["peers"])
        need(sent < 5_000_000, f"g1 sent {sent} bytes: its tunnel carries itself")
        log(f"g1 itself reaches the target through g2 after {secs} s, so an unbound check would answer; {sent} bytes sent")

    breaks("LAN port of g1 down", port_down, lambda: ns("g1", "ip", "link", "set", "lan", "up"))
    breaks("LAN of g1 dead with its port up", lambda: ns("site", "ip", "link", "set", "g1", "nomaster"),
           lambda: ns("site", "ip", "link", "set", "g1", "master", "br0"))
    lab.settle(check={"address": TARGET, "port": 8080})
    wait("first TCP check", lambda: route()["check"]["state"] == "ok", 45)
    breaks("TCP port check, LAN of g1 dead", lambda: ns("site", "ip", "link", "set", "g1", "nomaster"),
           lambda: ns("site", "ip", "link", "set", "g1", "master", "br0"), "port 8080")
    lab.settle(check={"address": TARGET, "port": 9})
    wait("refused port counts as an answer", lambda: route()["check"]["state"] == "ok", 45)

    log("-- the checked device is down for both gateways: the preferred one keeps the traffic")
    for host in ("g1", "g2"):
        lab.settle(host, check={"address": "10.50.0.77"})
    wait("failing checks", lambda: all(route(h)["check"]["state"] == "failing" for h in ("g1", "g2")), 60)
    moves("g1")
    lab.settle("g2", check=None)
    lab.settle(check={"address": TARGET})
    wait("check", lambda: route()["check"]["state"] == "ok", 60)
    moves("g1", 120)

    log("-- the controller restarts while g1 is failing")
    ns("site", "ip", "link", "set", "g1", "nomaster")
    moves("g2")
    lab.stop("controller")
    need(all(lab.through() == "g2" for _ in range(3)), "traffic stopped with the controller")
    lab.serve(new, "zl")
    log(f"traffic through g2 again {moves('g2', 90)} s after the controller came back")
    wait("failing check after the restart", lambda: route()["check"]["state"] == "failing", 60)
    ns("site", "ip", "link", "set", "g1", "master", "br0")
    moves("g1", 150)

    log("-- the site server's own firewall drops ping")
    ns("s", "nft", "-f", "-", data="table inet zl {\nchain i {\ntype filter hook input priority 0\nicmp type echo-request drop\n}\n}\n")
    test = lab.ok("POST", "/paths/tests", {"a": lab.device("c")["id"], "b": lab.device("s")["id"]})
    wait("connection test", lambda: not lab.ok("GET", "/paths/tests/" + test["id"])["running"], 30)
    test = lab.ok("GET", "/paths/tests/" + test["id"])
    to_s, to_c = (test[x]["result"]["ping"] for x in "ab")
    ns("s", "nft", "delete", "table", "inet", "zl")
    log(f"path {test['verdict']}; pings to it {to_s}, pings from it {to_c}")
    need(test["verdict"] in ("direct", "relay") and to_s["sent"] and not to_s["answered"] and to_c["answered"],
         "the test does not tell the connection from the device")

    log("-- a server on the site stops its client")
    lab.stop("s")
    need(not own_lan(lab), "the server lost its LAN with the client")
    need(ns("s", "ping", "-n", "-q", "-c", "1", "-W", "2", TARGET, check=False).returncode == 0, "the server lost the site")

    log("-- g1 stops altogether")
    lab.stop("g1", signal.SIGKILL)
    log(f"traffic moved to g2 after {moves('g2', 120)} s")
    lab.node(new, "g1", *lab.flags["g1"])
    log(f"traffic back on g1 after {moves('g1', 180)} s")
    events = [r["action"] for r in lab.pg.rows("zl")["audit_log"] if r["action"].startswith("route.check")]
    need(not own_lan(lab), f"no route to their own LAN on {own_lan(lab)}")
    log(f"audit: {events.count('route.check_failed')} failures, {events.count('route.check_recovered')} recoveries")
    log("PASS gateways")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("scenario", choices=["upgrade", "gateways"])
    cli.add_argument("--pg", required=True)
    cli.add_argument("--new", required=True)
    cli.add_argument("--old", nargs="+", default=[])
    cli.add_argument("--keep-logs", help="Copy the programs' logs here")
    args = cli.parse_args()
    need(os.geteuid() == 0, "run as root (network namespaces)")
    work = tempfile.mkdtemp(prefix="zl-")
    os.chmod(work, 0o711)
    pg = lab = None
    try:
        pg = Postgres(args.pg, work)
        lab = Lab(work, pg)
        new = Release(args.new, work)
        if args.scenario == "upgrade":
            upgrade(lab, new, [Release(d, work) for d in args.old])
        else:
            gateways(lab, new)
        return 0
    except RuntimeError as e:
        log(f"FAIL: {e}")
        if lab and args.keep_logs:
            lab.explain()
        return 1
    finally:
        if lab:
            lab.down()
        if pg:
            pg.stop()
        if args.keep_logs:
            Path(args.keep_logs).mkdir(parents=True, exist_ok=True)
            for f in Path(work).glob("*.log"):
                shutil.copy(f, args.keep_logs)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
