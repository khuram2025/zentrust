"""Verify the UI's network staging without applying any real host changes."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "managed"))
import standalone as app


class NetworkTrial(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "directory-enabled").write_text("192.168.50.10")
        (root / "setup-plan.json").write_text(json.dumps({"overlay": "10.246.0.0/24"}))
        self.profile = dict(prefix=24, gateway="192.168.50.1", dns="192.168.50.1")
        ports = [{"ifname": "ens160", "addr_info": [{"local": "192.168.50.10"}]}]
        self.data = {}
        self.trial = root / "runtime.yaml"
        self.plan = root / "saved.yaml"
        for p in (
            patch.multiple(app, PLAN=self.plan, TRIAL=self.trial),
            patch.multiple(app.op, STATE=root, ETC=root),
            patch.object(app.op, "output", return_value=json.dumps(ports)),
            patch.object(app, "publish"),
        ):
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(app.op, "run")
        self.run = p.start()
        self.addCleanup(p.stop)
        p = patch.object(app.op, "ok", return_value=False)
        self.active = p.start()
        self.addCleanup(p.stop)

    def test_confirm_preserves_current_address(self):
        app.static("static-trial", self.profile, self.data)
        self.assertFalse(self.plan.exists())
        self.assertEqual(self.trial.stat().st_mode & 0o777, 0o600)
        self.run.assert_any_call("netplan", "generate", umask=0o022)
        self.run.assert_any_call("netplan", "apply", umask=0o022, timeout=30)
        self.active.return_value = True
        app.static("static-confirm", None, self.data)
        self.assertFalse(self.trial.exists())
        config = json.loads(self.plan.read_text())["network"]["ethernets"]["ens160"]
        self.assertEqual(config["addresses"], ["192.168.50.10/24"])

    def test_timeout_restores_saved_plan(self):
        self.plan.write_text("previous")
        app.static("static-trial", self.profile, self.data)
        with self.assertRaises(SystemExit):
            app.static("static-confirm", None, self.data)
        app.revert(self.data)
        self.assertEqual(self.plan.read_text(), "previous")
        self.assertFalse(self.trial.exists())
        self.assertNotIn("trial", self.data)
        self.run.assert_called_with("netplan", "apply", umask=0o022)

    def test_gateway_rejected_before_any_change(self):
        for gw in ("192.168.51.1", "192.168.50.0", "192.168.50.10", "192.168.50.255"):
            with self.assertRaises(SystemExit):
                app.static("static-trial", dict(self.profile, gateway=gw), self.data)
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
