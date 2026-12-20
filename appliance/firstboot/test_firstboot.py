"""Exercise first-start validation without writing network or system settings."""

import io
import json
import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class FirstBoot(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, "fchmod"):
            self.enterContext(patch("os.fchmod", create=True))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plan = Path(self.tmp.name) / "test.yaml"
        self.choose = runpy.run_path(str(Path(__file__).with_name("zt-setup")))["choose"]
        self.select_address = self.choose.__globals__["select_address"]
        self.confirm = self.choose.__globals__["confirm_address"]
        self.local = self.choose.__globals__["local_console"]
        self.trial = self.plan.with_name("trial.yaml")
        self.commands = []
        self.ports = {"ens160": ["192.168.50.10"]}
        self.choose.__globals__.update(
            PLAN=self.plan,
            TRIAL=self.trial,
            confirm_address=lambda: True,
            hosts=lambda: self.ports,
            run=lambda *args, **kwargs: self.commands.append(args),
        )

    def select(self, *answers, tty="/dev/tty1"):
        values = iter(answers)
        self.choose.__globals__["ask"] = lambda *_: next(values)
        with patch("os.ttyname", return_value=tty, create=True), patch(
            "pathlib.Path.read_text", return_value="test"
        ), patch("builtins.print"):
            return self.select_address()

    def static(self, gateway="192.168.50.1", confirm="APPLY"):
        return self.select("ens160", "static", "192.168.50.10/24", gateway, "192.168.50.1", confirm)

    def test_reserved_ip(self):
        self.assertEqual(self.select("ens160", "current"), "192.168.50.10")
        self.assertFalse(self.plan.exists())
        for ips in ([], ["192.168.50.10", "192.168.50.11"], ["203.0.113.5"]):
            self.ports["ens160"] = ips
            with self.assertRaises(ValueError):
                self.select("ens160", "current")
        self.assertFalse(self.commands)

    def test_not_confirmed(self):
        with self.assertRaises(ValueError):
            self.select("ens160", "static", tty="/dev/pts/1")
        with self.assertRaises(ValueError):
            self.static(confirm="cancel")
        for gateway in ("192.168.50.0", "192.168.50.10", "192.168.50.255", "192.168.51.1"):
            with self.assertRaises(ValueError):
                self.static(gateway)
        self.assertFalse(self.commands)
        self.assertFalse(self.plan.exists())

    def test_static(self):
        self.assertEqual(self.static(), "192.168.50.10")
        config = json.loads(self.plan.read_text())["network"]["ethernets"]["ens160"]
        self.assertEqual(config["addresses"], ["192.168.50.10/24"])
        self.assertFalse(config["dhcp4"])
        self.assertEqual(config["routes"], [{"to": "default", "via": "192.168.50.1"}])
        self.assertEqual(config["nameservers"]["addresses"], ["192.168.50.1"])
        self.assertEqual(self.commands, [("netplan", "generate"), ("netplan", "apply")])
        self.assertFalse(self.trial.exists())

    def test_sudo_console_with_no_lease(self):
        self.ports["ens160"] = []
        def apply(*args, **kwargs):
            if args[1] == "apply":
                self.assertTrue(self.trial.exists())
                self.assertFalse(self.plan.exists())
                self.ports["ens160"] = ["192.168.50.10"]
        self.choose.__globals__["run"] = apply
        with patch("os.ttyname", return_value="/dev/pts/0", create=True), patch(
            "pathlib.Path.samefile", side_effect=[True, True]
        ) as same, patch("pathlib.Path.read_text", return_value="test"), patch(
            "builtins.print"
        ), patch("builtins.input", side_effect=["", "", "192.168.50.10/24", "192.168.50.1", "1.1.1.1", "APPLY"]) as prompts:
            self.assertEqual(self.choose(), "192.168.50.10")
            self.assertIn("[static]", prompts.call_args_list[1].args[0])
            self.assertEqual([c.args[0] for c in same.call_args_list], ["/usr/bin/sudo", "/dev/tty1"])

    def test_remote_or_unverified_parent_is_denied(self):
        for checks in ([True, False], [False], PermissionError()):
            with patch("pathlib.Path.samefile", side_effect=checks), self.assertRaises(ValueError):
                self.select("ens160", "static", tty="/dev/pts/1")
        with patch("os.ttyname", side_effect=OSError(), create=True):
            self.assertFalse(self.local())
        self.assertFalse(self.commands)

    def test_retry(self):
        with patch("os.ttyname", return_value="/dev/tty1", create=True), patch(
            "pathlib.Path.read_text", return_value="test"
        ), patch("builtins.print"), patch("builtins.input", side_effect=[
            "", "static", "192.168.50.10/24", "192.168.50.1", "0.0.0.0", "yes", "", "current"
        ]):
            self.assertEqual(self.choose(), "192.168.50.10")
        self.assertFalse(self.commands)

    def test_explicit_confirmation_only(self):
        for value, ready, expected in [("", True, False), ("REVERT\n", True, False),
                                       ("\n", False, False), ("\n", True, True)]:
            with patch("sys.stdin", io.StringIO(value)), patch("builtins.print"), patch(
                "select.select", return_value=([1] if ready else [], [], [])
            ):
                self.assertEqual(self.confirm(), expected)

    def test_reject_existing_ip_restores_previous_file(self):
        self.plan.write_text("previous")
        self.choose.__globals__["confirm_address"] = lambda: False
        with self.assertRaises(ValueError):
            self.static()
        self.assertEqual(self.plan.read_text(), "previous")
        self.assertFalse(self.trial.exists())
        self.assertEqual(self.commands.count(("netplan", "apply")), 2)

    def test_rollback(self):
        self.ports["ens160"] = []
        with patch("time.sleep"), self.assertRaises(ValueError):
            self.static()
        self.assertFalse(self.plan.exists())
        self.assertEqual(self.commands[-1], ("netplan", "apply"))
        self.plan.write_text("test")
        def fail_trial(*args, **kwargs):
            if args[1] == "generate":
                raise subprocess.CalledProcessError(1, args)
            self.commands.append(args)
        self.choose.__globals__["run"] = fail_trial
        with self.assertRaises(subprocess.CalledProcessError):
            self.static()
        self.assertEqual(self.plan.read_text(), "test")
        self.assertEqual(self.commands[-1], ("netplan", "apply"))


if __name__ == "__main__":
    unittest.main()
