"""Root services publish state the controller reads; it must never meet a file it cannot open."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


def load():
    # fcntl and grp exist on Linux only; the function under test needs just grp
    stubs = {name: types.ModuleType(name) for name in ("fcntl", "grp") if not importlib.util.find_spec(name)}
    spec = importlib.util.spec_from_file_location("operations", Path(__file__).with_name("operations.py"))
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


class ManagementPreflight(unittest.TestCase):
    def setUp(self):
        self.op = load()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.op.ETC = self.op.STATE = self.root
        (self.root/"standalone").touch()
        (self.root/"directory-enabled").write_text("192.0.2.9")
        (self.root/"gateway.json").write_text('{"ports":[{"name":"ens32"}]}')
        self.op.no_trial = lambda: None

    def link(self, name, addr):
        return dict(ifname=name, addr_info=[dict(family="inet", scope="global", local=addr)])

    def test_drift_never_reaches_install_or_sequence_reservation(self):
        for rows in ([], [self.link("ens160","192.0.2.10")], [self.link("ens32","192.0.2.9")],
                     [self.link("ens160","192.0.2.9"),self.link("ens192","192.0.2.9")]):
            self.op.output = lambda *a: self.op.json.dumps(rows)
            with patch.object(self.op, "verified") as verify, self.assertRaises(SystemExit) as exc:
                self.op.apply()
            verify.assert_not_called()
            self.assertEqual(str(exc.exception), self.op.ADDRESS_CHANGED)
            self.assertFalse((self.root/"sequence").exists())

    def test_dhcp_reservation_static_and_ha(self):
        self.op.output = lambda *a: self.op.json.dumps([self.link("ens160","192.0.2.9")])
        self.op.check_management_address()
        self.op.output = lambda *a: "[]"
        (self.root/"ha-address").touch()
        self.op.check_management_address()
        (self.root/"ha-address").unlink()
        (self.root/"gateway.json").write_text('{"ports":[]}')
        self.op.check_management_address()


class Atomic(unittest.TestCase):
    def setUp(self):
        self.op = load()
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.steps = steps = []
        real = os.replace
        group = types.SimpleNamespace(gr_gid=4321)
        self.enterContext(patch.object(self.op.grp, "getgrnam", lambda name: group, create=True))
        self.enterContext(patch("os.fchown", lambda fd, uid, gid: steps.append(("group", uid, gid)), create=True))
        self.enterContext(patch("os.fchmod", lambda fd, mode: steps.append(("mode", mode)), create=True))
        self.enterContext(patch("os.replace", lambda a, b: (steps.append(("replace",)), real(a, b))))

    def test_group_and_mode_are_set_before_the_file_appears(self):
        target = self.dir / "standalone-state.json"
        self.op.atomic(target, b"{}", 0o640, "zentrust")
        self.assertEqual(self.steps, [("group", 0, 4321), ("mode", 0o640), ("replace",)])
        self.assertEqual(target.read_bytes(), b"{}")

    def test_no_group_leaves_the_owner_alone(self):
        self.op.atomic(self.dir / "sequence", b"1")
        self.assertEqual(self.steps, [("mode", 0o600), ("replace",)])

    def test_publishers_do_not_change_the_group_afterwards(self):
        for name in ("standalone", "directory", "maintenance", "route_change"):
            source = Path(__file__).with_name(name + ".py").read_text(encoding="utf-8")
            self.assertNotIn("os.chown(", source, name)


class Upkeep(unittest.TestCase):
    """What the health report says about backups and storage. None: not known."""

    def setUp(self):
        self.op = load()
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(self.op, "ETC", self.dir))
        self.unit = dict(LoadState="loaded", ActiveState="inactive", Result="success", InactiveEnterTimestamp="@1000")
        self.enterContext(patch.object(self.op, "output", self.show))
        self.enterContext(patch.object(self.op, "ok", lambda *argv: True))

    def show(self, *argv):
        self.assertEqual(argv[:3], ("systemctl", "show", "zentrust-backup.service"))
        if self.unit is None:
            raise self.op.sp.CalledProcessError(1, argv)
        return "\n".join(f"{k}={v}" for k, v in self.unit.items())

    def test_how_the_latest_run_ended(self):
        good = {"at": 1000, "ok": True, "result": "success"}
        self.assertEqual(self.op.last_backup(None, 0), good)
        self.unit.update(ActiveState="failed", Result="exit-code", InactiveEnterTimestamp="@2000")
        bad = self.op.last_backup(good, 1000)
        self.assertEqual(bad, {"at": 2000, "ok": False, "result": "exit-code"})
        # `systemctl reset-failed` is not a backup
        self.unit.update(ActiveState="inactive", Result="success")
        self.assertEqual(self.op.last_backup(bad, 1000), bad)
        # neither is a run that has not ended, a restart, or systemd not answering
        self.unit.update(ActiveState="activating", InactiveEnterTimestamp="@3000")
        self.assertEqual(self.op.last_backup(bad, 1000), bad)
        self.unit.update(ActiveState="inactive", InactiveEnterTimestamp="")
        self.assertEqual(self.op.last_backup(bad, 1000), bad)
        self.unit = None
        self.assertEqual(self.op.last_backup(bad, 1000), bad)
        self.assertIsNone(self.op.last_backup(None, 0))

    def test_a_newer_file_ends_a_failure(self):
        bad = {"at": 2000, "ok": False, "result": "exit-code"}
        # made by hand while the timer is off: systemd has forgotten the run
        self.unit["InactiveEnterTimestamp"] = ""
        self.assertEqual(self.op.last_backup(bad, 2000), bad)
        self.assertEqual(self.op.last_backup(bad, 2500), {"at": 2500, "ok": True, "result": "success"})
        # not while it is being written, and not by a file from the future
        self.assertEqual(self.op.last_backup(bad, 2**40), bad)
        self.unit["ActiveState"] = "activating"
        self.assertEqual(self.op.last_backup(bad, 2500), bad)
        # a run that failed later still did
        self.unit.update(ActiveState="failed", Result="timeout", InactiveEnterTimestamp="@3000")
        self.assertEqual(self.op.last_backup(bad, 2500), {"at": 3000, "ok": False, "result": "timeout"})

    def test_a_damaged_report_is_not_believed(self):
        self.unit = None
        for before in ("x", [], {"at": "now", "ok": True}, {"at": 5}, {"at": True, "ok": True}):
            self.assertIsNone(self.op.last_backup(before, 9), before)

    def test_backups(self):
        with patch.object(self.op, "latest", return_value=None):
            b = self.op.backups({"role": "Standalone"}, None)
            self.assertEqual((b["expected"], b["configured"], b["since"], b["newest"]), (True, False, None, 0))
            key = self.dir / "backup.passphrase"
            key.write_text("s3cret")
            os.utime(key, (500, 500))
            b = self.op.backups({"role": "Standby"}, None)
            self.assertEqual((b["expected"], b["configured"], b["since"]), (False, True, 500))
            self.assertNotIn("s3cret", str(b))
        with patch.object(self.op, "latest", side_effect=PermissionError):
            self.assertIsNone(self.op.backups({"role": "Primary"}, None)["newest"])

    def volumes(self, total, free, devices):
        def stat(path):
            if path not in devices:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=devices[path])
        with (patch.object(self.op.os, "stat", stat),
              patch.object(self.op.shutil, "disk_usage", lambda path: types.SimpleNamespace(total=total, free=free))):
            return self.op.volumes()

    def test_volumes(self):
        gib = 2**30
        same = {"/": 1, "/var/lib/postgresql": 1, "/var/backups/zentrust": 1}
        [v] = self.volumes(40*gib, 20*gib, same)
        self.assertEqual(v, dict(name="system", free=20*gib, total=40*gib, low=6*gib, critical=2*gib))
        # large volumes do not need a share of their size, small ones need room for an update
        [v] = self.volumes(1000*gib, 0, same)
        self.assertEqual((v["low"], v["critical"]), (10*gib, 3*gib))
        [v] = self.volumes(8*gib, 0, same)
        self.assertEqual((v["low"], v["critical"]), (gib*3//2, gib))
        both = self.volumes(40*gib, 0, {"/": 1, "/var/backups/zentrust": 2})
        self.assertEqual([v["name"] for v in both], ["system", "backup"])
        self.assertEqual(self.volumes(1, 1, {}), [])


if __name__ == "__main__":
    unittest.main()
