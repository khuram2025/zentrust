"""Deterministic power-fencing and dual-router failure cases."""

import importlib.util
import json
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

source = Path(__file__).resolve().parents[2] / "appliance/ha/coordinator.py"
spec = importlib.util.spec_from_file_location("coordinator", source)
coordinator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coordinator)


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.host = Mock()
        self.host.vm.side_effect = lambda r: r
        self.host.peer.side_effect = lambda r: "b" if r == "a" else "a"
        self.host.vmlist.return_value = {"b"}
        self.host.fenced.return_value = True
        self.watch = coordinator.Coordinator(self.host, Mock())

    def evidence(self, age=0):
        return coordinator.Evidence(
            "a", "1/22", time.time() - age, time.monotonic() - age
        )

    def test_no_evidence_no_promotion(self):
        self.watch.poll()
        self.host.promote.assert_not_called()

    def test_expired_clock_jump_bad_fence_and_wrong_survivor(self):
        for age, alive, fenced in [
            (29, {"b"}, True),
            (-5, {"b"}, True),
            (0, {"b"}, False),
            (0, {"a"}, True),
            (0, set(), True),
        ]:
            with self.subTest(age=age, alive=alive, fenced=fenced):
                self.watch.proof = self.evidence(age)
                self.host.vmlist.return_value = alive
                self.host.fenced.return_value = fenced
                self.watch.poll()
                self.host.promote.assert_not_called()

    def test_fresh_fence_consumed_once(self):
        self.watch.proof = self.evidence()
        self.watch.poll()
        self.watch.poll()
        self.host.promote.assert_called_once_with("b", "1/22")

    def test_administrative_pause_invalidates_proof(self):
        self.watch.proof = self.evidence()
        self.watch.pause()
        self.watch.poll()
        self.host.promote.assert_not_called()

    def test_partition_leaves_peer_fenced(self):
        self.watch.proof = self.evidence()
        self.host.vmlist.return_value = {"a", "b"}
        self.host.connect.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.watch.poll()
        self.host.promote.assert_not_called()

    def test_config_transaction(self):
        for mode in ["success", "different", "commit-failed", "slow-rollback"]:
            with self.subTest(mode=mode):
                calls = []

                def run(node, cmd, data=None, mode=mode, calls=calls):
                    op = cmd.split()[-1]
                    calls.append((node, op))
                    if op == "prepare":
                        return (
                            b"b" * 64
                            if node == "a" and mode == "different"
                            else b"a" * 64
                        )
                    if (
                        op == "commit"
                        and node == "a"
                        and mode in ("commit-failed", "slow-rollback")
                    ):
                        raise RuntimeError
                    if op == "rollback" and node == "a" and mode == "slow-rollback":
                        raise TimeoutError
                    if op == "describe":
                        return json.dumps(
                            {"revision": "a" * 64 if mode == "success" else "old"}
                        )

                result = coordinator.transaction(run, ["b", "a"], {"release": "old"})
                self.assertEqual(result, "applied" if mode == "success" else "rejected")
                self.assertEqual(
                    [r for r, cmd in calls if cmd == "commit"],
                    [] if mode == "different" else ["b", "a"],
                )
                self.assertEqual(
                    [r for r, cmd in calls if cmd == "rollback"],
                    [] if mode == "success" else ["a", "b"],
                )
