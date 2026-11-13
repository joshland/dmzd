"""Rig block helpers in suite_a that are plain functions (reports 12: a shadowed name, a signature that ticks)."""
import os
import sys
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import suite_a  # noqa: E402


class RulesetNorm(unittest.TestCase):
    def test_meter_ticks_and_counters_do_not_change_the_signature(self):
        a = ('counter c { packets 1 bytes 2 }\nset m {\n  flags dynamic,timeout\n  elements = { 10.0.0.1 expires 4m59s, 10.0.0.2 expires 3m }\n}\n'
             'set p {\n  elements = { 22, 80 }\n}\n')
        b = ('counter c { packets 9 bytes 99 }\nset m {\n  flags dynamic,timeout\n  elements = { 10.0.0.1 expires 4m10s }\n}\n'
             'set p {\n  elements = { 22, 80 }\n}\n')
        self.assertEqual(suite_a.ruleset_norm(a), suite_a.ruleset_norm(b))

    def test_dynamic_set_member_count_comment_is_ignored(self):
        # run 260, A.P5: "size 65535 # count 1" appeared and vanished with the meter's members.
        a = 'set m {\n\t\tsize 65535\t# count 1\n\t\tflags dynamic,timeout\n}\n'
        b = 'set m {\n\t\tsize 65535\n\t\tflags dynamic,timeout\n}\n'
        self.assertEqual(suite_a.ruleset_norm(a), suite_a.ruleset_norm(b))

    def test_a_static_set_change_is_still_seen(self):
        a = 'set p {\n  elements = { 22, 80 }\n}\n'
        b = 'set p {\n  elements = { 22, 80, 443 }\n}\n'
        self.assertNotEqual(suite_a.ruleset_norm(a), suite_a.ruleset_norm(b))


class DigUntil(unittest.TestCase):
    def test_retries_a_cold_timeout_until_noerror(self):
        import suitelib
        seq = iter([("TIMEOUT", [], [], 9, ""), ("TIMEOUT", [], [], 9, ""), ("NOERROR", [], [["a"] * 5], 0, "")])
        r = suitelib.dig_until("s", "example.com", _dig=lambda *a, **k: next(seq), _sleep=lambda s: None)
        self.assertEqual(r[0], "NOERROR")

    def test_gives_up_after_the_wait(self):
        import suitelib
        n = []
        r = suitelib.dig_until("s", "x", wait=0, _dig=lambda *a, **k: n.append(1) or ("TIMEOUT", [], [], 9, ""), _sleep=lambda s: None)
        self.assertEqual((r[0], len(n)), ("TIMEOUT", 1))


class PendingNames(unittest.TestCase):
    def test_pending_change_forward_is_a_dict_and_pending_file_a_path(self):
        self.assertIsInstance(suite_a.PENDING_FWD, dict)
        self.assertIsInstance(suite_a.PENDING, str)


if __name__ == "__main__":
    unittest.main()
