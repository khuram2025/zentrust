"""Gateway validation does not need root, real links or a database."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"appliance"/"managed"))
with patch.dict(sys.modules, {"fcntl": object(), "grp": object()} if sys.platform == "win32" else {}):
    import gateway as gw


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"ports": [{"name": "ens2", "mac": "02:00:00:00:00:01", "address": "172.20.8.1/24"}],
                    "routes": [{"interface": "ens2", "prefix": "172.20.9.0/24", "via": "172.20.8.2"}]}
        self.inv = {"ens2": "02:00:00:00:00:01"}
        self.protected = [gw.NET("10.0.0.0/24"), gw.NET("172.20.10.0/24")]

    def validate(self):
        return gw.validate(self.cfg, self.inv, self.protected)

    def test_upgrade_and_new_default(self):
        import json
        with patch.object(gw.op, "read", return_value=json.dumps(self.cfg)):
            previous = gw.config()
        self.assertEqual(gw.routed_plan(previous), {})
        self.cfg["routes"].append(dict(interface="ens2", prefix="172.20.8.0/24", via=""))
        gw.normalize_modes(self.cfg, previous)
        self.assertEqual([r["mode"] for r in self.cfg["routes"]], ["nat", "routed"])
        self.assertEqual(gw.routed_plan(self.cfg), {"172.20.8.0/24": None})
        self.cfg["routes"][0]["mode"] = "auto"
        with self.assertRaises(gw.Invalid):
            self.validate()
        with self.assertRaises(gw.Invalid):
            gw.validate_drafts(self.cfg["routes"])

    def test_scoped_sources_mixed_with_nat(self):
        route = self.cfg["routes"][0]
        route.update(network="0123456789abcdef", mode="routed")
        self.cfg["routes"].append(dict(interface="ens2", prefix="172.20.8.0/24", via="", mode="nat"))
        self.validate()
        with patch.object(gw, "sql", return_value=""):
            with self.assertRaisesRegex(gw.Invalid, "IPv4 pool"):
                gw.routed_plan(self.cfg)
        with patch.object(gw, "sql", return_value="0123456789abcdef|10.201.0.0/24"):
            plan = gw.routed_plan(self.cfg)
        self.assertEqual(plan, {route["prefix"]: [route["network"], "10.201.0.0/24"]})
        rules = gw.forward_rules(self.cfg, plan, "100.64.0.0/10")
        replies = gw.reply_rules(self.cfg).splitlines()
        self.assertEqual(len(replies), len({r["interface"] for r in gw.active_routes(self.cfg)}))
        self.assertTrue(all(r.startswith('iifname "') and r.endswith("ct state established accept") for r in replies))
        self.assertIn("ip saddr 10.201.0.0/24 ip daddr 172.20.9.0/24", rules)
        self.assertIn("ip saddr 100.64.0.0/10 ip daddr 172.20.8.0/24", rules)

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

    def test_legacy_profile_and_pause(self):
        self.assertEqual(gw.active_routes(self.cfg), self.cfg["routes"])
        self.cfg["ports"][0]["enabled"] = False
        self.validate()
        self.assertEqual(gw.active_routes(self.cfg), [])
        self.assertEqual(len(self.cfg["routes"]), 1)

    def test_invalid_interface_settings(self):
        port = self.cfg["ports"][0]
        for bad in [dict(enabled=0), dict(enabled="false"), dict(mode="auto"),
                    dict(mode="dhcp"), dict(mode="static", address="")]:
            self.cfg["ports"][0] = dict(port, **bad)
            with self.assertRaises(ValueError):
                self.validate()

    def test_dhcp_lease_must_match_protected_networks_and_next_hop(self):
        self.cfg["ports"][0].update(mode="dhcp", address="")
        self.assertIsNone(self.validate()["ens2"])
        for addr in ["10.0.0.2/24", "172.20.7.1/24", "172.20.8.2/24", "172.20.8.255/24"]:
            with self.assertRaises(ValueError):
                gw.validate(self.cfg, self.inv, self.protected, {"ens2":addr})
        self.assertTrue(gw.validate(self.cfg, self.inv, self.protected, {"ens2":"172.20.8.3/24"}))

    def test_protect_primary_by_name_and_mac(self):
        port = self.cfg["ports"][0]
        port.update(enabled=False)
        with patch.object(gw.op, "ETC") as root, patch.object(gw, "config"), patch.object(gw, "inventory") as inv:
            root.__truediv__.return_value.exists.side_effect = [True, False, True] * 3
            for name, mac in [(port["name"], "02:00:00:00:00:09"), ("ens3", port["mac"])]:
                inv.return_value = [dict(name=name, mac=mac, primary=True)]
                with self.assertRaisesRegex(ValueError, "primary management"):
                    gw.validate_local(self.cfg)
            inv.return_value = []
            with self.assertRaisesRegex(ValueError, "cannot be identified"):
                gw.validate_local(self.cfg)

    def test_scope_validation_and_storage(self):
        import json
        from unittest.mock import MagicMock
        route = self.cfg["routes"][0]
        for bad in ["", "*", "global", "A"*16, "0"*17, "1234;delete", None]:
            route["network"] = bad
            with self.assertRaises(ValueError):
                self.validate()
        node = MagicMock()
        device = "00000000-0000-0000-0000-000000000001"
        node.__truediv__.return_value.read_bytes.return_value = json.dumps({"device_id":device}).encode()
        with patch.object(gw, "STATE", node), patch.object(gw, "sql") as query:
            for scope in ["0123456789abcdef", None]:
                if scope:
                    route["network"] = scope
                else:
                    del route["network"]
                self.validate()
                gw.sync_scopes(self.cfg)
                encoded = query.call_args.args[0].split("decode('")[1].split("'")[0]
                self.assertEqual(json.loads(bytes.fromhex(encoded)), {device:{route["prefix"]:scope or ""}})
            self.cfg["ports"][0]["enabled"] = False
            gw.sync_scopes(self.cfg)
            encoded = query.call_args.args[0].split("decode('")[1].split("'")[0]
            self.assertEqual(json.loads(bytes.fromhex(encoded)), {device:{}})

    def test_route_edit_and_delete_are_guarded_by_revision_and_approval(self):
        from unittest.mock import MagicMock
        import json
        state = MagicMock()
        state.__truediv__.return_value.read_bytes.return_value = json.dumps({
            "device_id": "00000000-0000-0000-0000-000000000001"
        }).encode()
        with patch.object(gw, "STATE", state), patch.object(gw, "config", return_value=self.cfg), \
             patch.object(gw, "sql", return_value="172.20.9.0/24"), patch.object(gw, "validate_local"), \
             patch.object(gw, "run") as run:
            edit = deepcopy(self.cfg)
            edit["routes"][0]["network"] = "0123456789abcdef"
            mode_change = deepcopy(self.cfg)
            mode_change["routes"][0]["mode"] = "routed"
            for new in [edit, mode_change, dict(self.cfg, routes=[])]:
                with self.assertRaisesRegex(gw.Invalid, "another session"):
                    gw.apply(dict(release="stale", routing=new))
                with self.assertRaisesRegex(gw.Invalid, "Withdraw"):
                    gw.apply(dict(release=gw.revision(self.cfg), routing=new))
            run.assert_not_called()

    def test_subnet_correction_and_duplicate_scope(self):
        self.cfg["routes"][0]["prefix"] = "172.20.9.5/24"
        with self.assertRaisesRegex(gw.Invalid, "172.20.9.0/24"):
            self.validate()
        self.cfg["routes"][0]["prefix"] = "172.20.9.0/24"
        self.cfg["routes"].append(dict(self.cfg["routes"][0], network="0123456789abcdef"))
        with self.assertRaisesRegex(gw.Invalid, "existing route"):
            self.validate()

    def test_draft_lifecycle_does_not_touch_forwarding(self):
        row = dict(interface="ens2", prefix="172.20.7.2/32", via="")
        self.cfg["routes"][0]["mode"] = "nat"
        configs = [self.cfg, dict(self.cfg, drafts=[row]),
                   dict(self.cfg, drafts=[dict(row, network="0123456789abcdef")]), self.cfg]
        with patch.object(gw.op,"ETC") as etc, patch.object(gw, "snapshot"), \
             patch.object(gw.op, "atomic") as write, patch.object(gw, "run") as run:
            etc.__truediv__.return_value.exists.side_effect = [True,False]*3
            for old, new in zip(configs, configs[1:]):
                with patch.object(gw,"config",return_value=old):
                    gw.apply(dict(release=gw.revision(old),routing=new))
                self.assertEqual(gw.active_routes(new), self.cfg["routes"])
            self.assertEqual(write.call_count, 3)
            run.assert_not_called()
        for rows in [[row,row],[dict(row, prefix="172.20..2/32")],[dict(row,via="bad")],
                     [dict(row,network="invalid")], [dict(row,extra="invalid")]]:
            with self.assertRaises(ValueError):
                gw.validate_drafts(rows)
