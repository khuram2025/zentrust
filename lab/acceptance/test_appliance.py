"""Offline release gate tests. No network or root privileges required."""
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from types import SimpleNamespace

source = Path(__file__).resolve().parents[2] / "appliance/managed/operations.py"
spec = importlib.util.spec_from_file_location("operations", source)
ops = importlib.util.module_from_spec(spec)
# The command entry point uses an advisory lock on Linux. The pure release
# checks below can run on Windows without that module.
with patch.dict("sys.modules", {"fcntl": SimpleNamespace(), "grp": SimpleNamespace()}):
    spec.loader.exec_module(ops)


class TestAppliance(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        folder = Path(work.name)
        for name in ("ETC", "STAGE", "STATE"):
            self.enterContext(patch.object(ops, name, folder))
        self.folder = folder
        self.enterContext(patch.object(ops, "access", return_value=SimpleNamespace(pending=lambda: None, Invalid=ValueError)))
        self.package_lock = self.enterContext(patch.object(ops, "package_lock"))
        for name in ("release.pub", "release.sig", "controller.deb"):
            (folder/name).write_bytes(b"fixture")
        (folder/"channel").write_text("lab")
        (folder/"sequence").write_text("2")
        self.m = dict(channel="lab", sequence=3, schema=17, expires=2000,
                      version="2", sha256=ops.digest(folder/"controller.deb"))
        self.enterContext(patch.object(ops.time, "time", return_value=1000))
        self.enterContext(patch.object(ops, "schema", return_value=17))
        self.verify = self.enterContext(patch.object(ops, "ok", return_value=True))
        self.enterContext(patch.object(ops, "output", side_effect=self.output))
        self.space = self.enterContext(patch.object(ops.shutil, "disk_usage", return_value=SimpleNamespace(free=2**34)))

    def output(self, command, *args):
        if command == "dpkg-deb":
            return {"Package": "zentrust-controller", "Architecture": "amd64", "Version": "2"}[args[-1]]
        return "amd64" if command == "dpkg" else "1"

    def plan(self, **updates):
        (self.folder/"release.json").write_text(json.dumps(dict(self.m, **updates)))
        return ops.verified()

    def test_valid_plan_does_not_consume_sequence(self):
        self.assertEqual(self.plan()[0]["version"], "2")
        self.assertEqual((self.folder/"sequence").read_text(), "2")

    def test_release_rejections(self):
        for change, message in [
            (dict(channel="stable"), "Channel"), (dict(sequence=2), "Replay"),
            (dict(expires=999), "Expired"), (dict(schema=18), "Schema"),
            (dict(sha256="invalid"), "digest"), (dict(version="3"), "Version")
        ]:
            with self.subTest(change=change), self.assertRaisesRegex(SystemExit, message):
                self.plan(**change)

    def test_insufficient_storage(self):
        self.space.return_value = SimpleNamespace(free=256)
        with self.assertRaisesRegex(SystemExit, "space"):
            self.plan()

    def test_untrusted_signature(self):
        self.verify.return_value = False
        with self.assertRaisesRegex(SystemExit, "signature"):
            self.plan()

    def test_downgrade(self):
        self.verify.side_effect = lambda command, *args: command != "dpkg"
        with self.assertRaisesRegex(SystemExit, "Downgrade"):
            self.plan()

    def test_schema_change_blocks_automated_rollback(self):
        old = self.folder/"previous.deb"
        old.write_bytes(b"old")
        (self.folder/"previous.sha256").write_text(ops.digest(old))
        (self.folder/"previous.schema").write_text("16")
        with patch.object(ops, "run") as install, self.assertRaisesRegex(SystemExit, "supervised"):
            ops.rollback()
        install.assert_not_called()

    def test_database_upgrade_names_where_it_starts(self):
        m, _ = self.plan(schema=20, schema_from=17)
        self.assertTrue(ops.database_upgrade(m))
        # the same release seen again once the database is on 20, and a plain release
        with patch.object(ops, "schema", return_value=20):
            self.assertFalse(ops.database_upgrade(m))
        self.assertFalse(ops.database_upgrade(self.m))

    def test_database_upgrade_rejections(self):
        for change in [
            dict(schema=20), dict(schema=20, schema_from=16), dict(schema=20, schema_from=18),
            dict(schema=16, schema_from=17), dict(schema=17.0), dict(schema="17"),
            dict(schema=20, schema_from="17"), dict(schema=20, schema_from=True),
        ]:
            with self.subTest(change=change), self.assertRaisesRegex(SystemExit, "Schema"):
                self.plan(**change)

    def install(self, after, ha=False, **release):
        """Runs apply() on a staged release; the database is on 17 before and on `after` once installed."""
        m = dict(self.m, **release)
        deb = self.folder/"controller.deb"
        (self.folder/"current.deb").write_bytes(b"installed")
        b = self.folder/"backup"
        b.write_bytes(b"backup")
        ops.os.utime(b, (990, 990))
        (self.folder/"offhost.sha256").write_text(ops.digest(b))
        if ha:
            (self.folder/"ha-address").write_text("x")
        state = {"schema": 17, "installed": False}

        def run(*argv, **kwargs):
            if argv[:2] == ("dpkg", "-i") and argv[2] == deb:
                state.update(schema=after, installed=True)

        for name, value in [("verified", lambda: (m, deb)), ("backup", lambda: b), ("passive", lambda: ha),
                            ("audit", lambda: None), ("report", lambda event: None),
                            # os.fchmod is missing on Windows, where these checks also run
                            ("atomic", lambda path, data, mode=0o600: path.write_bytes(data)),
                            ("installed_health", lambda standby: None),
                            ("output", lambda command, *args: "2" if command == "dpkg-query" and state["installed"] else "1"),
                            ("schema", lambda: state["schema"])]:
            self.enterContext(patch.object(ops, name, side_effect=value))
        self.run_calls = self.enterContext(patch.object(ops, "run", side_effect=run))
        ops.apply()

    def test_ubuntu_busy_keeps_sequence_and_rollback_cache(self):
        self.package_lock.side_effect = SystemExit("Ubuntu package manager busy")
        saved = self.folder / "previous.deb"
        saved.write_bytes(b"unchanged")
        with self.assertRaisesRegex(SystemExit, "busy"):
            self.install(17)
        self.run_calls.assert_not_called()
        self.assertEqual((self.folder / "sequence").read_text(), "2")
        self.assertEqual(saved.read_bytes(), b"unchanged")

    def test_plain_release_keeps_the_database(self):
        self.install(17)
        self.assertEqual((self.folder/"previous.schema").read_text(), "17")
        self.assertEqual((self.folder/"release").read_text(), "release 3")

    def test_database_upgrade_installs_and_records_the_old_version(self):
        self.install(20, schema=20, schema_from=17)
        # rollback compares against the version the previous package runs on
        self.assertEqual((self.folder/"previous.schema").read_text(), "17")
        self.assertEqual((self.folder/"release").read_text(), "release 3")
        with self.assertRaisesRegex(SystemExit, "supervised"):
            ops.rollback()

    def test_unannounced_or_short_migration_fails(self):
        for after, release in [(18, {}), (19, dict(schema=20, schema_from=17))]:
            with self.subTest(after=after), self.assertRaisesRegex(SystemExit, "supervised"):
                self.install(after, **release)
            self.assertFalse((self.folder/"release").exists())

    def test_database_upgrade_refused_on_an_ha_pair(self):
        with self.assertRaisesRegex(SystemExit, "supervised procedure"):
            self.install(20, ha=True, schema=20, schema_from=17, standby_safe=True)
        self.run_calls.assert_not_called()
