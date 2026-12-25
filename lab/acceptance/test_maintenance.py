"""Exercise the appliance's signed OS track without invoking a package manager."""

import importlib.util
import json
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

source = Path(__file__).resolve().parents[2] / "appliance/managed/maintenance.py"
spec = importlib.util.spec_from_file_location("maintenance", source)
jobs = importlib.util.module_from_spec(spec)
with (
    patch.object(sys, "path", sys.path.copy()),
    patch.dict(
        sys.modules, {name: SimpleNamespace() for name in ("fcntl", "pwd", "grp")}
    ),
):
    spec.loader.exec_module(jobs)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.root = Path(root)
        self.meta = {
            "version": "2.1",
            "channel": "lab",
            "product": "zentrust-os",
            "sequence": 3,
            "arch": "amd64",
            "expires": int(time.time()) + 600,
            "sha256": "a" * 64,
            "ubuntu": "26.04",
            "package": "wget",
        }
        self.enterContext(patch.multiple(jobs.op, STATE=self.root, ETC=self.root))
        self.enterContext(patch.object(jobs.op, "output", return_value="amd64"))
        self.valid = self.enterContext(patch.object(jobs.op, "ok", return_value=True))
        self.enterContext(patch.object(jobs, "installed", return_value="1"))
        self.enterContext(patch.object(jobs, "receive", side_effect=self.receive))
        self.enterContext(
            patch.object(
                jobs.platform,
                "freedesktop_os_release",
                return_value={"ID": "ubuntu", "VERSION_ID": "26.04"},
            )
        )
        (self.root / "channel").write_text("lab")
        (self.root / "sequence").write_text("10")

    def receive(self, product, name, folder, limit):
        self.assertEqual(product, "os")
        if name == "release.json":
            (folder / name).write_text(json.dumps(self.meta))
        else:
            (folder / name).write_bytes(b"fixture")

    def test_cli_maintenance_lock_retries_without_replaying_work(self):
        fake = SimpleNamespace(LOCK_EX=1, LOCK_NB=2, flock=unittest.mock.Mock(side_effect=[BlockingIOError(), None]))
        with patch.object(jobs.op, "fcntl", fake), patch.object(jobs.op.time, "sleep"):
            jobs.op.acquire_maintenance_lock(object())
        self.assertEqual(fake.flock.call_count, 2)
        fake.flock = unittest.mock.Mock(side_effect=BlockingIOError())
        with patch.object(jobs.op, "fcntl", fake), patch.object(jobs.op.time, "monotonic", side_effect=[0, 6]):
            with self.assertRaisesRegex(SystemExit, "busy"):
                jobs.op.acquire_maintenance_lock(object())
        self.assertEqual(fake.flock.call_count, 1)

    def test_independent_os_sequence(self):
        offer = jobs.offer("os", self.root / "first")
        self.assertTrue(offer["available"])
        (self.root / "os-sequence").write_text("3")
        with self.assertRaisesRegex(SystemExit, "replay"):
            jobs.offer("os", self.root / "second")

    def test_core_offer_marks_a_database_upgrade(self):
        core = dict(self.meta, product="zentrust-controller", sequence=11, schema=20, schema_from=17)
        for name in ("ubuntu", "package"):
            core.pop(name)

        def receive(product, name, folder, limit):
            (folder / name).write_text(json.dumps(core))

        with (
            patch.object(jobs, "receive", side_effect=receive),
            patch.object(jobs.op, "schema", return_value=17),
        ):
            self.assertTrue(jobs.offer("controller", self.root / "a")["database_upgrade"])
            core.update(standby_safe=True)
            with self.assertRaisesRegex(SystemExit, "Wrong release target"):
                jobs.offer("controller", self.root / "b")
            core.update(standby_safe=False, schema_from=16)
            with self.assertRaisesRegex(SystemExit, "Schema mismatch"):
                jobs.offer("controller", self.root / "c")
            core.update(schema=17)
            core.pop("schema_from")
            self.assertFalse(jobs.offer("controller", self.root / "d")["database_upgrade"])

    def test_invalid_target(self):
        for i, (key, value) in enumerate(
            [
                ("ubuntu", "24.04"),
                ("arch", "arm64"),
                ("package", "unknown"),
                ("channel", "stable"),
                ("version", "--option"),
                ("product", "zentrust-controller"),
                ("expires", 0),
                ("sha256", "invalid"),
                ("sequence", True),
            ]
        ):
            with (
                self.subTest(key=key),
                patch.dict(self.meta, {key: value}),
                self.assertRaises(SystemExit),
            ):
                jobs.offer("os", self.root / str(i))

    def test_bad_signature(self):
        self.valid.return_value = False
        with self.assertRaisesRegex(SystemExit, "Signature"):
            jobs.offer("os", self.root / "bad")

    def test_modified_payload_is_rejected_before_apt(self):
        with (
            patch.object(jobs.op, "run") as run,
            self.assertRaisesRegex(SystemExit, "payload"),
        ):
            jobs.system_update(self.meta, self.root)
        run.assert_not_called()

    def test_only_a_finished_check_is_dated(self):
        def check(offer):
            state = {}
            with (
                patch.object(jobs.op, "replication", return_value={"role": "Standalone"}),
                patch.object(jobs.op, "network_status", return_value={"interfaces": []}),
                patch.object(jobs, "offer", side_effect=offer),
                patch.object(jobs, "save"),
                patch.object(jobs, "QUEUE", self.root / "rolling.json"),
            ):
                try:
                    jobs.perform({"action": "check"}, state, self.root)
                except SystemExit:
                    pass
            return state.get("checked")

        self.assertAlmostEqual(check([None, None]), time.time(), delta=5)
        self.assertIsNone(check(SystemExit("Signature rejected")))

    def test_no_live_ha_os_install(self):
        with (
            patch.dict(sys.modules, {"local_access": SimpleNamespace(pending=lambda: None)}),
            patch.object(jobs.op, "replication", return_value={"role": "Primary"}),
            patch.object(jobs.op, "backup", return_value=source),
            patch.object(jobs.op, "digest", return_value="b" * 64),
            patch.object(jobs.time, "time", return_value=source.stat().st_mtime + 1),
            patch.object(jobs, "offer", return_value=dict(self.meta, available=True)),
            patch.object(jobs, "system_update") as install,
        ):
            req = {
                "action": "install-os",
                "release": self.meta["sha256"],
                "backup": "b" * 64,
            }
            with self.assertRaisesRegex(SystemExit, "HA needs"):
                jobs.perform(
                    req,
                    {"os": dict(self.meta, available=True), "backup": "b" * 64},
                    self.root,
                )
            install.assert_not_called()
