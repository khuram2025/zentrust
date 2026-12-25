"""Local access rules without a firewall: what is accepted, and how the saved file changes.

The trial, rollback, restart and races run on a real firewall in local_access_lab.py.
"""
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

source = Path(__file__).resolve().parents[2] / "appliance"
with patch.object(sys, "path", [str(source / "managed"), *sys.path]), patch.dict(sys.modules):
    for name in ("fcntl", "grp", "pwd"):
        try:
            importlib.import_module(name)
        except ImportError:
            sys.modules[name] = SimpleNamespace()
    spec = importlib.util.spec_from_file_location("local_access", source / "managed/local_access.py")
    la = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(la)

LAN = "192.168.50.0/24"
ME = "192.168.50.20"
SETUP = (source / "nftables/zentrust-appliance.nft").read_text(encoding="utf-8").replace("192.0.2.0/24", LAN)


def rule(source=LAN, port="", https=True, ssh=False, ping=False, enabled=True):
    return dict(source=source, port=port, https=https, ssh=ssh, ping=ping, enabled=enabled)


class Rules(unittest.TestCase):
    def rows(self, *rows, ssh=True, old=(), client=ME, via="ens33"):
        return la.normalize(list(rows), ["ens33", "ens34"], ssh, list(old), client, via)

    def refused(self, text, *rows, **kw):
        with self.assertRaisesRegex(la.Invalid, text):
            self.rows(*rows, **kw)

    def test_accepted(self):
        got = self.rows(rule(ME), rule("10.0.0.0/8", "ens34", ssh=True), rule("0.0.0.0/0", https=False, ping=True))
        self.assertEqual([r["source"] for r in got], [ME + "/32", "10.0.0.0/8", "0.0.0.0/0"])
        self.rows(rule(port="ens33"), rule(enabled=False, port="ens34"))

    def test_the_owner_keeps_the_console(self):
        for rows in ([rule("10.0.0.0/8")], [rule(enabled=False)], [rule(https=False, ping=True)]):
            self.refused("the address you are using now", *rows)
        self.refused("through ens33", rule(port="ens34"))
        self.rows(rule(port="ens34"), via=None)  # the way back cannot be told: the test itself decides

    def test_sources(self):
        for bad in ("192.168.50.7/24", "fe80::1", "", "example.com", "192.168.50.0/33", "192.168.050.1", '1.1.1.1"; flush ruleset'):
            self.refused("Enter an IPv4 address", rule(), rule(bad))
        for public in ("0.0.0.0/0", "203.0.113.0/24", "100.64.0.0/10", "172.0.0.0/8"):
            self.refused("private IPv4", rule(), rule(public))
            self.refused("private IPv4", rule(), rule(public, https=False, ssh=True))
            self.rows(rule(), rule(public, https=False, ping=True))
        # one that setup or an earlier version already allowed may stay, with no more than it had
        self.rows(rule(), rule("203.0.113.0/24"), old=[rule("203.0.113.0/24")])
        self.refused("private IPv4", rule(), rule("203.0.113.0/24", ssh=True), old=[rule("203.0.113.0/24")])

    def test_interfaces_and_services(self):
        self.refused("available interface", rule(), rule(port="ens99"))
        self.rows(rule(), rule(port="ens99"), old=[rule("10.0.0.0/8", port="ens99")])
        name = 'x" accept'
        self.refused("available interface", rule(), rule(port=name), old=[rule(port=name)])
        self.refused("at least one service", rule(), rule("10.0.0.0/8", https=False))
        self.refused("stays off", rule(ssh=True), ssh=False)
        self.refused("already a rule", rule(), rule(ping=True))

    def test_shape(self):
        self.refused("Keep 1 to 48")
        self.refused("Keep 1 to 48", *[rule(f"10.0.{n}.0/24") for n in range(49)])
        for bad in ({}, dict(rule(), more=1), dict(rule(), https=1), dict(rule(), source=5), None):
            self.refused("Invalid rule", rule(), bad)


class File(unittest.TestCase):
    def taken_over(self, text):
        rows, ssh, head, tail = la.parse(text)
        return rows, ssh, head + la.block(rows, ssh) + tail

    def test_the_file_from_setup(self):
        rows, ssh, text = self.taken_over(SETUP)
        self.assertEqual(rows, [rule(ssh=True), rule("0.0.0.0/0", https=False, ping=True)])
        self.assertTrue(ssh)
        self.assertNotIn("MGMT_NET", text)
        self.assertEqual(la.parse(text)[:2], (rows, True))
        # device, relay, redirect, forward and output rules are the same as before
        for kept in ("tcp dport { 443, 8443 } accept", "udp dport 3478 accept", "redirect to :8443",
                     "ct state established,related accept", "ip6 nexthdr icmpv6", "hook forward priority filter; policy drop"):
            self.assertEqual(text.count(kept), 1, kept)
        self.assertEqual(text.count("dport 9443"), 1)

    def test_several_console_networks_and_ssh_off(self):
        web = f"    ip saddr $MGMT_NET {la.HTTPS}\n"
        text = SETUP.replace(web, f"    ip saddr {{ $MGMT_NET, 10.1.0.0/16 }} {la.HTTPS}\n")
        text = text.replace(f"    ip saddr $MGMT_NET {la.SSH}\n", "")
        rows, ssh, after = self.taken_over(text)
        self.assertFalse(ssh)
        self.assertEqual([r["source"] for r in rows if r["https"]], [LAN, "10.1.0.0/16"])
        self.assertFalse(any(r["ssh"] for r in rows))
        self.assertNotIn("dport 22", after)

    def test_disabled_rules_are_kept_but_not_loaded(self):
        _, _, head, tail = la.parse(SETUP)
        rows = [rule(port="ens33"), rule("10.9.9.9/32", ssh=True, enabled=False)]
        text = head + la.block(rows, True) + tail
        self.assertEqual(la.parse(text)[0], rows)
        loaded = [s for s in text.splitlines() if not s.strip().startswith("#")]
        self.assertFalse(any("10.9.9.9" in s for s in loaded))
        self.assertIn(f'    iifname "ens33" ip saddr {LAN} {la.HTTPS}', loaded)

    def test_edited_by_hand_is_refused(self):
        managed = self.taken_over(SETUP)[2]
        for text in (SETUP.replace("chain input", "chain in"), SETUP + f"\n# {la.START}", "",
                     SETUP.replace("udp dport 3478 accept", "udp dport 3478 accept\n    tcp dport 22 accept"),
                     SETUP.replace("udp dport 3478 accept", "udp dport 3478 accept\n    tcp dport { 9443, 80 } accept"),
                     SETUP.replace(la.LEGACY, la.ERRORS),
                     managed.replace(f"ip saddr {LAN} {la.HTTPS}", la.HTTPS),
                     managed.replace(la.END, "# end")):
            with self.assertRaisesRegex(la.Invalid, "edited by hand"):
                la.parse(text)

    def test_the_command_line_adds_a_network(self):
        managed = self.taken_over(SETUP)[2]
        rows = la.parse(la.admit(managed, "10.7.0.0/16"))[0]
        self.assertEqual(rows[-1], rule("10.7.0.0/16", ssh=True))
        self.assertEqual(rows[:2], la.parse(managed)[0])
        # one that is there and turned off is turned on, not added twice
        _, ssh, head, tail = la.parse(managed)
        off = head + la.block([rule(), rule("10.7.0.0/16", enabled=False, ping=True)], ssh) + tail
        self.assertEqual(la.parse(la.admit(off, "10.7.0.0/16"))[0][1], rule("10.7.0.0/16", ssh=True, ping=True))


class Requests(unittest.TestCase):
    """The order of checks around a trial, with the firewall itself replaced."""

    def setUp(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        self.firewall = folder / "nftables.conf"
        self.firewall.write_text(SETUP)
        for name in ("STATE", "CANDIDATE", "TRIAL", "RESTORE"):
            self.enterContext(patch.object(la, name, folder / name))
        self.enterContext(patch.multiple(la.op, FIREWALL=self.firewall, STATE=folder))
        self.enterContext(patch.multiple(la, interfaces=lambda: [dict(name="ens33", up=True, addresses=[])],
                                         reached_by=lambda _: "ens33", live=lambda: "x", loaded=lambda *_: "x",
                                         running=lambda _: False))
        self.stage = self.enterContext(patch.object(la, "stage"))

    def ask(self, do, blocked=None, **kw):
        return la.handle(dict(operation=do, source=ME, sent=la.time.time() * 1000, age=0, revision=la.digest(SETUP), **kw), blocked)

    def test_reading_changes_nothing(self):
        view = self.ask("read")
        self.assertEqual((view["pending"], view["problem"], view["ssh"], view["via"]), (False, None, True, "ens33"))
        self.assertEqual(self.firewall.read_text(), SETUP)

    def test_refusals_before_a_test(self):
        rows = la.parse(SETUP)[0]
        for text, kw in (("no changes", dict(rules=rows)), ("Finish the pending", dict(rules=rows, blocked="Finish the pending update"))):
            with self.assertRaisesRegex(la.Invalid, text):
                self.ask("stage", **kw)
        self.firewall.write_text(SETUP + "\n")
        with self.assertRaisesRegex(la.Invalid, "changed since this page"):
            self.ask("stage", rules=[rule()])
        for do in ("confirm", "revert"):
            with self.assertRaisesRegex(la.Invalid, "already ended"):
                self.ask(do)
        self.stage.assert_not_called()

    def test_confirming(self):
        now = la.time.monotonic()
        p = dict(client=ME, started=now - 10, deadline=now + 60, active=la.digest("x"), revision="r")
        for text, change, client, opened in (
            ("computer that started", {}, "192.168.50.21", now),
            ("earlier connection", {}, ME, now - 11),
            ("test is ending", dict(deadline=now + 4), ME, now),
            ("firewall changed", dict(active="other"), ME, now),
        ):
            with self.assertRaisesRegex(la.Invalid, text):
                la.confirm(dict(p, **change), client, opened)
        self.assertEqual(self.firewall.read_text(), SETUP)

    def test_a_failure_tells_the_browser_nothing_internal(self):
        sent = []
        with patch.object(la, "handle", side_effect=OSError("/etc/secret")), patch.object(la.sys, "stderr"):
            la.serve(SimpleNamespace(sendall=sent.append), {})
        self.assertNotIn("secret", json.loads(sent[0])["error"])


if __name__ == "__main__":
    unittest.main()
