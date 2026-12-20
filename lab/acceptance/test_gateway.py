"""Gateway validation does not need root, real links or a database."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"appliance"/"managed"))
with patch.dict(sys.modules, {"fcntl": object()} if sys.platform == "win32" else {}):
    import gateway as gw


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"ports": [{"name": "ens2", "mac": "02:00:00:00:00:01", "address": "172.20.8.1/24"}],
                    "routes": [{"interface": "ens2", "prefix": "172.20.9.0/24", "via": "172.20.8.2"}]}
        self.inv = {"ens2": "02:00:00:00:00:01"}
        self.protected = [gw.NET("10.0.0.0/24"), gw.NET("172.20.10.0/24")]

    def validate(self):
        return gw.validate(self.cfg, self.inv, self.protected)

    def test_valid_direct_and_remote(self):
        self.cfg["routes"].append(dict(interface="ens2", prefix="172.20.8.0/24", via=""))
        self.assertIn("ens2", self.validate())
        self.assertEqual({}, gw.validate(gw.EMPTY, {}, []))

    def test_port_identity(self):
        for name in ["ens1", "lo", "ens2;id", "ztmgmt", "ztha"]:
            self.cfg["ports"][0]["name"] = name
            with self.assertRaises(ValueError):
                self.validate()
        self.cfg["ports"][0].update(name="ens2", mac="02:00:00:00:00:02")
        with self.assertRaises(ValueError):
            self.validate()

    def test_protected_destinations(self):
        for prefix in ["10.0.0.0/22", "172.20.10.1/32", "0.0.0.0/0", "203.0.113.0/24",
                       "127.0.0.1/32", "169.254.0.0/16", "172.20.9.1/24", "172.20.8.0/25"]:
            self.cfg["routes"][0]["prefix"] = prefix
            with self.assertRaises(ValueError):
                self.validate()

    def test_bad_next_hop(self):
        for via in ["", "172.20.8.1", "172.20.8.255", "172.20.8.0", "172.20.7.1", "bad"]:
            self.cfg["routes"][0]["via"] = via
            with self.assertRaises(ValueError):
                self.validate()

    def test_overlap_and_revision(self):
        orig = gw.revision(self.cfg)
        self.cfg["routes"].append(deepcopy(self.cfg["routes"][0]))
        self.assertNotEqual(orig, gw.revision(self.cfg))
        with self.assertRaises(ValueError):
            self.validate()

    def test_no_unexpected_fields(self):
        self.cfg["routes"][0]["command"] = "ignored"
        with self.assertRaises(ValueError):
            self.validate()
