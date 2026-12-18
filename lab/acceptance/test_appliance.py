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
with patch.dict("sys.modules", {"fcntl": SimpleNamespace()}):
    spec.loader.exec_module(ops)


class TestAppliance(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        folder = Path(work.name)
        for name in ("ETC", "STAGE", "STATE"):
            self.enterContext(patch.object(ops, name, folder))
        self.folder = folder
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
