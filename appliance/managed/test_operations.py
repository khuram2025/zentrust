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


if __name__ == "__main__":
    unittest.main()
