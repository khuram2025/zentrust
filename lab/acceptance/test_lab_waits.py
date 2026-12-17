"""Unit tests for the lab's wait helpers (no lab needed):
python3 -m unittest discover -s lab/acceptance -p 'test_*.py'"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import upgrade_compat as U  # noqa: E402


def scripted(polls):
    """path_to that answers poll by poll: polls is a list of
    (a's path to b, b's path to a); the last poll repeats."""
    state = {"i": 0, "calls": 0}

    def path_to(n, _o):
        p = polls[min(state["i"], len(polls) - 1)]
        state["calls"] += 1
        if state["calls"] % 2 == 0:
            state["i"] += 1
        return p[0] if n == "a" else p[1]
    path_to.polls = lambda: state["calls"] // 2
    return path_to


class WaitRelayBoth(unittest.TestCase):
    def test_alternating_ends_never_count(self):
        # a on the relay while b is direct, then the other way round: no
        # single poll had both on the relay, so it must not return
        fn = scripted([("relay", "direct"), ("direct", "relay")])
        with self.assertRaises(RuntimeError):
            U.wait_relay_both("a", "b", timeout=0.3, every=0, path_to=fn)

    def test_both_in_one_poll(self):
        fn = scripted([("direct", "direct"), ("relay", "direct"), ("direct", "relay"), ("relay", "relay")])
        together, seen = U.wait_relay_both("a", "b", timeout=5, every=0, path_to=fn)
        self.assertEqual(set(seen), {"a", "b"})
        self.assertGreaterEqual(together, max(seen.values()))
        self.assertEqual(fn.polls(), 4)  # true only on the fourth poll

    def test_both_at_once(self):
        fn = scripted([("relay", "relay")])
        U.wait_relay_both("a", "b", timeout=5, every=0, path_to=fn)
        self.assertEqual(fn.polls(), 1)

    def test_one_end_stays_direct(self):
        fn = scripted([("relay", "direct")])
        with self.assertRaises(RuntimeError):
            U.wait_relay_both("a", "b", timeout=0.3, every=0, path_to=fn)


if __name__ == "__main__":
    unittest.main()
