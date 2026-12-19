"""Offline validation of router intent and isolation."""

import copy
import importlib.util
import ipaddress
import unittest
from pathlib import Path

source = Path(__file__).resolve().parents[2] / "appliance/managed/routing.py"
spec = importlib.util.spec_from_file_location("routing", source)
router = importlib.util.module_from_spec(spec)
spec.loader.exec_module(router)


def example():
    return {
        "icmp": True,
        "tcp": [8443],
        "udp": [3478],
        "ports": {
            "ztwest": {
                "address": "10.1.1.1/30",
                "peer": "10.1.1.2",
                "mac": "02:00:00:00:00:01",
                "mode": "ospf",
                "learn": ["10.1.2.0/24"],
                "static": ["10.1.3.0/24"],
            },
            "zteast": {
                "address": "10.2.1.1/30",
                "peer": "10.2.1.2",
                "mac": "02:00:00:00:00:02",
                "mode": "bgp",
                "local_as": 64513,
                "remote_as": 64514,
                "learn": ["10.2.2.0/24"],
                "static": [],
            },
        },
    }


class RoutingTests(unittest.TestCase):
    def test_filter_scope(self):
        cfg = example()
        router.validate(cfg, [])
        bird, nft = router.rules(cfg, {"ztwest": "a" * 32, "zteast": "b" * 32})
        self.assertIn("algorithm hmac sha256", bird)
        self.assertIn("authentication cryptographic", bird)
        self.assertIn("password " + chr(34) + "b" * 32 + chr(34), bird)
        self.assertIn("10.1.3.0/24 via 10.1.1.2", bird)
        self.assertIn("import where net ~ [ 10.2.2.0/24 ]", bird)
        self.assertIn("export where net ~ [ 10.1.3.0/24, 10.1.2.0/24 ]", bird)
        self.assertIn("ip saddr 10.2.1.2 ip daddr 10.2.1.1 tcp dport 179", nft)
        self.assertEqual(nft.count("policy drop"), 2)
        self.assertNotIn("ztmgmt", nft)
        self.assertNotIn("ztha", nft)

    def test_protected_routes(self):
        cfg = example()
        for prefix in (
            "0.0.0.0/0",
            "10.2.1.0/30",
            "10.2.2.128/25",
            "10.1.3.0/24",
            "203.0.113.0/24",
            "10.9.0.0/16",
            "::/0",
        ):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                item = copy.deepcopy(cfg)
                item["ports"]["ztwest"]["learn"] = [prefix]
                router.validate(item, [ipaddress.IPv4Network("10.9.1.0/24")])

    def test_invalid_parameters(self):
        for k, v in (
            ("mode", "unknown"),
            ("peer", "10.9.9.9"),
            ("address", "10.1.1.1/24"),
            ("remote_as", 64513),
            ("local_as", "64512;"),
            ("mac", "02:00:00:00:00:01"),
        ):
            cfg = example()
            cfg["ports"]["zteast"][k] = v
            with self.subTest(k=k), self.assertRaises(ValueError):
                router.validate(cfg, [])
        for port in (0, 65536, True, "443"):
            cfg = example()
            cfg["tcp"] = [port]
            with self.assertRaises(ValueError):
                router.validate(cfg, [])

    def test_static_only(self):
        cfg = example()
        for p in cfg["ports"].values():
            p.update(mode="static", learn=[])
            p.pop("local_as", None)
            p.pop("remote_as", None)
        router.validate(cfg, [])
        bird, nft = router.rules(cfg, {"ztwest": "a" * 32, "zteast": "b" * 32})
        self.assertNotIn("ospf", bird)
        self.assertNotIn("179", nft)
        self.assertIn("fixed4", bird)
