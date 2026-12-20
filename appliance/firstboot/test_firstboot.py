"""Exercise first-start validation without writing network or system settings."""

import json
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class FirstBoot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plan = Path(self.tmp.name) / "test.yaml"
        self.choose = runpy.run_path(str(Path(__file__).with_name("zt-setup")))["choose"]
        self.commands = []
        self.ports = {"ens160": ["192.168.50.10"]}
        self.choose.__globals__.update(
            PLAN=self.plan,
            hosts=lambda: self.ports,
            run=lambda *args: self.commands.append(args),
        )

    def select(self, *answers, tty="/dev/tty1"):
        values = iter(answers)
        self.choose.__globals__["ask"] = lambda *_: next(values)
        with patch("os.ttyname", return_value=tty), patch(
            "pathlib.Path.read_text", return_value="test"
        ), patch("builtins.print"):
            return self.choose()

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
        self.assertEqual(self.commands, [("netplan", "generate"), ("netplan", "try", "--timeout", "90")])

    def test_rollback(self):
        self.ports["ens160"] = []
        with self.assertRaises(ValueError):
            self.static()
        self.assertFalse(self.plan.exists())
        self.assertEqual(self.commands[-1], ("netplan", "apply"))
        self.plan.write_text("test")
        def fail_trial(*args):
            if args[1] == "try":
                raise subprocess.CalledProcessError(1, args)
            self.commands.append(args)
        self.choose.__globals__["run"] = fail_trial
        with self.assertRaises(subprocess.CalledProcessError):
            self.static()
        self.assertEqual(self.plan.read_text(), "test")
        self.assertEqual(self.commands[-1], ("netplan", "apply"))


if __name__ == "__main__":
    unittest.main()
