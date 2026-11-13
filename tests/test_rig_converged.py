"""A-4d / R-API-9: suitelib.wait_converged polls `dmzctl converged` and falls back (None) when the command or daemon is missing."""
import os
import sys
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import suitelib  # noqa: E402


class FakeDut:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = 0

    def dmzctl(self, args, timeout=600):
        self.calls += 1
        assert args == ["converged"]
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


class WaitConverged(unittest.TestCase):
    def run_wc(self, answers, within=20):
        clock = [0.0]
        d = FakeDut(answers)

        def sleep(s):
            clock[0] += s
        return suitelib.wait_converged(d, within, 5, sleep=sleep, now=lambda: clock[0]), d

    def test_polls_until_converged(self):
        (ok, text), d = self.run_wc([(1, "not converged:\n  x"), (1, "not converged:\n  x"), (0, "converged (HA MASTER)")])
        self.assertTrue(ok)
        self.assertEqual(d.calls, 3)

    def test_gives_up_with_the_last_reasons(self):
        (ok, text), d = self.run_wc([(1, "not converged:\n  handler pending: reload nftables")])
        self.assertIs(ok, False)
        self.assertIn("handler pending", text)
        self.assertEqual(d.calls, 5)  # t = 0, 5, 10, 15, 20

    def test_missing_daemon_or_command_is_none_at_once(self):
        for rc, out in [(1, "dmzctl: the daemon is not running: it alone can say whether the node has converged"), (2, "dmzctl: unknown command converged"), (124, "timeout after 30s")]:
            (ok, _), d = self.run_wc([(rc, out)])
            self.assertIsNone(ok, out)
            self.assertEqual(d.calls, 1)


if __name__ == "__main__":
    unittest.main()
