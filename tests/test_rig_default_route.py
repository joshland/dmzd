"""Rollback check (run 949): the management default via ens18 counts even when a WAN-segment lease put another default first."""
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import suitelib as L  # noqa: E402


def routes(*pairs):
    return (0, json.dumps([{"dst": "default", "gateway": g, "dev": d} for g, d in pairs]))


class DefaultRoute(unittest.TestCase):
    def test_prefers_the_named_dev(self):
        cases = [
            ("ens19 first, ens18 present", [("10.100.17.1", "ens19"), ("10.77.9.1", "ens18")], "ens18", ("10.77.9.1", "ens18")),
            ("only ens19", [("10.100.17.1", "ens19")], "ens18", ("10.100.17.1", "ens19")),
            ("no preference takes the first", [("10.100.17.1", "ens19"), ("10.77.9.1", "ens18")], None, ("10.100.17.1", "ens19")),
            ("none", [], "ens18", (None, None)),
        ]
        for name, rs, prefer, want in cases:
            with self.subTest(name), mock.patch.object(L, "sh", return_value=routes(*rs)):
                self.assertEqual(tuple(L.default_route(prefer=prefer)), want)

    def test_bad_json_is_no_route(self):
        with mock.patch.object(L, "sh", return_value=(1, "")):
            self.assertEqual(L.default_routes(), [])
            self.assertEqual(L.default_route(), (None, None))


if __name__ == "__main__":
    unittest.main()
