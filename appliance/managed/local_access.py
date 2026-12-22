"""Which computers reach this appliance's own services: console, SSH and ping, per interface.

Only the marked block in the input chain of /etc/nftables.conf is managed. A change is
tried on the running firewall first. A systemd timer that needs nothing but nft puts the
saved rules back after 90 seconds, and the file changes only once the same computer has
connected again. A restart during a trial therefore loads the saved rules.
"""
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys
import time

import operations as op

RUN = Path("/run/zt-local-access")
STATE = RUN / "pending.json"
CANDIDATE = RUN / "candidate.nft"   # the whole next file
TRIAL = RUN / "trial.nft"           # only the input chain, as tested
RESTORE = RUN / "restore.nft"       # only the input chain, what the timer loads
ADDRESS_TRIAL = Path("/run/netplan/99-zt-management.yaml")
SECONDS = 90
LIMIT = 48

START = "# ZenTrust local access "
END = "# End ZenTrust local access"
SSH = "tcp dport 22 ct state new add @ssh_ratelimit { ip saddr limit rate 10/minute } accept"
HTTPS = "tcp dport 9443 accept"
PING = "ip protocol icmp icmp type echo-request limit rate 20/second accept"
LEGACY = "ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 20/second accept"
ERRORS = "ip protocol icmp icmp type { destination-unreachable, time-exceeded } limit rate 20/second accept"
DEFINE = re.compile(r"^define MGMT_NET = (\S+).*\n", re.M)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
EVERYWHERE = "0.0.0.0/0"
LAN = [ip.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SERVICES = ("https", "ssh", "ping")
EDITED = "The firewall file was edited by hand, so its rules cannot be changed here."
DRIFT = ("The running firewall differs from the saved one. At the VM console, run "
         "sudo systemctl reload nftables to load the saved rules, or restart the appliance.")


class Invalid(Exception):
    """A refusal whose text is meant for the owner."""


def check(value, message=EDITED):
    if not value:
        raise Invalid(message)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


# ---- the rules and the file ------------------------------------------------

def interfaces():
    """Physical ports in the host's own network. Ports handed to the gateway or the
    router live in another namespace, where none of these services listen."""
    found = []
    for row in json.loads(op.output("ip", "-j", "-4", "addr", "show")):
        name = row["ifname"]
        if NAME.fullmatch(name) and (Path("/sys/class/net") / name / "device").exists():
            found.append(dict(name=name, up="LOWER_UP" in row.get("flags", []),
                              addresses=[a["local"] + "/" + str(a["prefixlen"]) for a in row.get("addr_info", [])
                                         if a.get("family") == "inet"][:4]))
    return sorted(found, key=lambda p: p["name"])


def reached_by(client):
    """The interface this appliance answers `client` on, or None if it cannot be told."""
    try:
        return json.loads(op.output("ip", "-j", "route", "get", client))[0].get("dev")
    except (OSError, sp.CalledProcessError, ValueError, LookupError):
        return None


def normalize(rows, ports, ssh, old, client, via):
    check(type(rows) is list and 1 <= len(rows) <= LIMIT, f"Keep 1 to {LIMIT} rules.")
    result = []
    for r in rows:
        check(type(r) is dict and set(r) == {"source", "port", "enabled", *SERVICES}
              and all(type(r[k]) is bool for k in ("enabled", *SERVICES))
              and type(r["port"]) is str and type(r["source"]) is str, "Invalid rule.")
        try:
            net = ip.IPv4Network(r["source"].strip())
        except ValueError:
            raise Invalid("Enter an IPv4 address or an aligned subnet, such as 192.168.50.0/24.") from None
        row = dict(r, source=str(net))
        # What already stands may stay, also when its adapter is missing or its source is public.
        same = [o for o in old if o["source"] == row["source"]]
        check(not r["port"] or r["port"] in ports or any(o["port"] == r["port"] for o in old),
              "Select an available interface.")
        check(not r["port"] or NAME.fullmatch(r["port"]), "Select an available interface.")
        check(any(r[k] for k in SERVICES), "Select at least one service.")
        check(not r["ssh"] or ssh, "SSH was turned off at setup and stays off.")
        for service in ("https", "ssh"):
            check(not r[service] or any(net.subnet_of(n) for n in LAN) or any(o[service] for o in same),
                  "Use private IPv4 addresses for the console and SSH. Only ping may be open to other addresses.")
        check(not any((e["source"], e["port"]) == (row["source"], row["port"]) for e in result),
              "There is already a rule for this source and interface. Combine their services.")
        result.append(row)
    mine = [r for r in result if r["enabled"] and r["https"]
            and ip.IPv4Address(client) in ip.IPv4Network(r["source"])]
    check(mine, f"Keep the console open for {client}, the address you are using now.")
    check(not via or any(r["port"] in ("", via) for r in mine),
          f"You reach the console through {via}. Keep a console rule for {client} on that interface.")
    return result


def block(rows, ssh):
    lines = [START + json.dumps(dict(rules=rows, ssh=ssh), separators=(",", ":")), ERRORS]
    for r in rows:
        if not r["enabled"]:
            continue
        match = f'iifname "{r["port"]}" ' if r["port"] else ""
        if r["source"] != EVERYWHERE:
            match += f"ip saddr {r['source']} "
        lines += [match + rule for key, rule in zip(SERVICES, (HTTPS, SSH, PING)) if r[key]]
    return "\n".join("    " + s for s in [*lines, END])


def parse(text):
    """(rules, whether SSH may be used, the file before the block, the file after it).

    Reads the block, or the rules setup wrote before this feature existed. Anything
    else was edited by hand and is refused rather than guessed at.
    """
    try:
        check(text.count("  chain input {\n") == 1)
        return managed(text) if START in text else original(text)
    except (ValueError, LookupError, TypeError):
        raise Invalid(EDITED) from None


def managed(text):
    head, rest = text.split("    " + START, 1)
    _, tail = rest.split("    " + END, 1)
    saved = json.loads(rest.splitlines()[0])
    check(head + block(saved["rules"], saved["ssh"]) + tail == text)
    return saved["rules"], saved["ssh"], head, tail


def original(text):
    mgmt = DEFINE.findall(text)
    check(len(mgmt) == 1 and text.count("    " + LEGACY + "\n") == 1)
    lines = text.splitlines(keepends=True)
    web = [s for s in lines if s.strip().endswith(HTTPS)]
    ssh = [s for s in lines if s.strip().endswith(SSH)]
    check(len(web) == 1 and len(ssh) <= 1 and web[0].startswith("    ip saddr "))
    check(not ssh or ssh[0] == "    ip saddr $MGMT_NET " + SSH + "\n")
    sources = web[0].strip()[len("ip saddr "):-len(HTTPS)].strip().strip("{}").replace("$MGMT_NET", mgmt[0])
    rows = {}
    for kind, values in (("https", sources.split(",")), ("ssh", mgmt if ssh else []), ("ping", [EVERYWHERE])):
        for value in values:
            source = str(ip.IPv4Network(value.strip()))
            row = rows.setdefault(source, dict(source=source, port="", https=False, ssh=False, ping=False, enabled=True))
            row[kind] = True
    # The one definition only these rules used goes too. `zt network stage` of an older
    # version then stops with an error instead of changing a name nothing reads.
    rest = DEFINE.sub("", text, count=1).replace("    " + LEGACY + "\n", "")
    if ssh:
        rest = rest.replace(ssh[0], "")
    head, tail = rest.split(web[0].rstrip("\n"))
    check(not re.search(r"dport (?:\{[^}]*\b)?(?:22|9443)\b", head + tail) and "$MGMT_NET" not in head + tail)
    return list(rows.values()), bool(ssh), head, tail


def admit(text, net):
    """The file with the console and SSH open for `net` on every interface, for `zt network stage`."""
    rows, ssh, head, tail = parse(text)
    row = next((r for r in rows if (r["source"], r["port"]) == (net, "")), None)
    if row is None:
        row = dict(source=net, port="", ping=False)
        rows = [*rows, row]
    row.update(https=True, ssh=ssh or bool(row.get("ssh")), enabled=True)
    return head + block(rows, ssh) + tail


# ---- the running firewall --------------------------------------------------

LIST = "exec nft -s -t list table inet zentrust_host"


def listing(*argv):
    # The set of recent SSH callers is left out of comparisons. nft gives it a size only when it
    # loads the set together with a rule that uses it, and notes how many addresses it holds now.
    return re.sub(r"^\t\tsize \d+.*\n", "", op.output(*argv), flags=re.M)


def live():
    return listing("sh", "-c", LIST)


def loaded(*files):
    """The host table after loading `files` one after another, in an empty network
    namespace of its own. The running firewall is never involved."""
    script = 'for f in "$@"; do nft -f "$f" || exit 1; done; ' + LIST
    return listing("unshare", "--net", "sh", "-c", script, "sh", *map(str, files))


def input_chain(table):
    """Commands that replace only the input chain with the one in this listing. They run
    as one transaction, and no other table, chain, set or connection is touched."""
    body = table.split("\tchain input {\n")[1].split("\n\t}")[0].splitlines()
    check(body[0].strip() == "type filter hook input priority filter; policy drop;")
    return "flush chain inet zentrust_host input\n" + "".join(
        "add rule inet zentrust_host input " + rule.strip() + "\n" for rule in body[1:] if rule.strip())


def state(p):
    op.atomic(STATE, json.dumps(p).encode())


def record(revision, result):
    op.atomic(op.STATE / "local-access.json",
              json.dumps(dict(revision=revision, result=result, time=int(time.time()))).encode())


def last():
    return json.loads(op.read(op.STATE / "local-access.json", "null"))


def running(unit):
    return op.output("systemctl", "show", "-P", "ActiveState", unit) in ("active", "activating", "deactivating", "reloading")


def quiet(unit):
    """Stops the timer, and waits for a rollback that had already started."""
    op.ok("systemctl", "stop", unit + ".timer")
    for _ in range(30):
        if not running(unit + ".service"):
            check(not running(unit + ".timer"), "The rollback timer could not be stopped.")
            return
        time.sleep(0.1)
    raise Invalid("A rollback is in progress. Refresh shortly.")


def finish(p, result):
    """Ends a trial with either its rules or the saved ones running, never something between.

    The timer stops only after the rules to keep are loaded, so an interruption here can
    never leave unconfirmed rules running without a rollback."""
    want, source = (p["active"], TRIAL) if result == "confirmed" else (p["before"], RESTORE)
    if digest(live()) != want:
        op.run("nft", "-f", source)
    quiet(p["unit"])
    check(digest(live()) == want, DRIFT)
    record(p["revision"], result)
    STATE.unlink()


def pending():
    """The running trial, if any. One that ended by its timer, by a restart or by an
    interrupted request is completed first."""
    if not STATE.exists():
        was = last()
        if was and was["result"] == "testing":
            record(was["revision"], "expired")
        return None
    p = json.loads(STATE.read_bytes())
    if p["started"] and running(p["unit"] + ".timer"):
        return p
    # The saved file decides: once it holds the tested rules, they were confirmed.
    finish(p, "confirmed" if digest(op.FIREWALL.read_text()) == p["revision"] else "expired")
    return None


def stage(text, following, client):
    check(not running("zt-network-revert.timer"), "A network change from the VM console is being tested. Finish it first.")
    check(not ADDRESS_TRIAL.exists(), "Finish the management address test first.")
    RUN.mkdir(mode=0o700, exist_ok=True)
    before = loaded(op.FIREWALL)
    check(live() == before, DRIFT)
    op.atomic(CANDIDATE, following.encode())
    active = loaded(CANDIDATE)
    op.atomic(TRIAL, input_chain(active).encode())
    op.atomic(RESTORE, input_chain(before).encode())
    # Rehearse the change and its rollback before the running firewall sees either.
    check(loaded(op.FIREWALL, TRIAL) == active and loaded(op.FIREWALL, TRIAL, RESTORE) == before,
          "These rules could not be verified. Nothing was changed.")
    p = dict(unit="zt-access-" + secrets.token_hex(8), client=client, revision=digest(following),
             previous=digest(text), before=digest(before), active=digest(active), started=0,
             deadline=time.monotonic() + SECONDS)
    state(p)
    record(p["revision"], "testing")
    try:
        # Falls back to the whole saved file should the table itself be gone by then.
        op.run("systemd-run", "--quiet", "--collect", "--unit=" + p["unit"], f"--on-active={SECONDS}s",
               "--timer-property=AccuracySec=100ms", "/bin/sh", "-c",
               f"/usr/sbin/nft -f {RESTORE} || /usr/sbin/nft -f {op.FIREWALL}")
        op.run("nft", "-f", TRIAL)
        check(digest(live()) == p["active"], "These rules could not be verified. The saved rules are back.")
        p["started"] = time.monotonic()
        state(p)
    except BaseException:
        finish(p, "failed")
        raise
    return p


def fresh(p, client, opened):
    """Whether the asking connection was opened after the trial rules took effect. An
    older one is let through by connection tracking and proves nothing."""
    return client == p["client"] and opened > p["started"]


def confirm(p, client, opened):
    check(client == p["client"], "Confirm from the computer that started the test.")
    check(fresh(p, client, opened), "This page still uses its earlier connection. Reload it, then confirm.")
    check(p["deadline"] - time.monotonic() > 5, "The test is ending. The saved rules are coming back.")
    check(digest(live()) == p["active"], "The firewall changed during the test. Revert, then try again.")
    following = CANDIDATE.read_bytes()
    check(digest(following.decode()) == p["revision"], "The test files changed. Revert, then try again.")
    # The decision is this one replacement. From here on every path, the timer's too, ends with these rules.
    op.atomic(op.FIREWALL, following, op.FIREWALL.stat().st_mode & 0o777)
    folder = os.open(op.FIREWALL.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)
    op.atomic(RESTORE, TRIAL.read_bytes())
    finish(p, "confirmed")


# ---- requests from the console ---------------------------------------------

def status(p, client, opened):
    text = CANDIDATE.read_text() if p else op.FIREWALL.read_text()
    view = dict(rules=[], ssh=False, ports=interfaces(), source=client, via=reached_by(client),
                revision=digest(text), pending=bool(p), remaining=0, fresh=False, mine=False,
                last=last(), problem=None)
    try:
        view["rules"], view["ssh"], _, _ = parse(text)
        if p:
            view.update(remaining=max(0, int(p["deadline"] - time.monotonic())),
                        fresh=fresh(p, client, opened), mine=client == p["client"])
        else:
            check(not running("zt-network-revert.timer"), "A network change from the VM console is being tested.")
            check(live() == loaded(op.FIREWALL), DRIFT)
    except Invalid as exc:
        view["problem"] = str(exc)
    return view


def handle(req, blocked=None):
    do = req["operation"]
    client = str(ip.IPv4Address(req["source"]))
    # When the browser's connection was accepted, on this process's clock. The controller sends
    # its age, which stays true when the clock is set; waiting for the lock is added to it.
    waited = max(0.0, time.time() - req["sent"] / 1000)
    opened = time.monotonic() - max(0, req["age"]) / 1000 - waited
    p = pending()
    if do == "stage":
        check(not blocked, blocked)
        check(not p, "Another change is being tested. Confirm or revert it first.")
        text = op.FIREWALL.read_text()
        check(digest(text) == req["revision"], "The rules changed since this page was loaded. Refresh and try again.")
        old, ssh, head, tail = parse(text)
        rows = normalize(req["rules"], [i["name"] for i in interfaces()], ssh, old, client, reached_by(client))
        check(rows != old, "There are no changes to test.")
        p = stage(text, head + block(rows, ssh) + tail, client)
    elif do in ("confirm", "revert"):
        check(p and p["revision"] == req["revision"], "This test has already ended. Refresh to see the rules in use.")
        if do == "confirm":
            confirm(p, client, opened)
        else:
            finish(p, "reverted")
        p = None
    else:
        check(do == "read", "Invalid request.")
    return status(p, client, opened)


def serve(conn, req, blocked=None):
    try:
        result = handle(req, blocked)
    except Invalid as exc:
        result = dict(error=str(exc))
    except (Exception, SystemExit) as exc:  # noqa: BLE001
        print("Local access failed:", type(exc).__name__, exc, file=sys.stderr)
        result = dict(error="The firewall could not be checked. See the zt-maintenance journal at the VM console.")
    conn.sendall(json.dumps(result).encode())
