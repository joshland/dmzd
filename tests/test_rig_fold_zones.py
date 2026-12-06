# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/suitelib.py fold_zones: the merged pair is one whole document (R-CFG-62, Q-CFG-12; rig run 1282, where a shallow merge kept `zones:` and
every mutated document failed validate with "zones: unknown key" and "lan.dhcp.range: required")."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import suitelib  # noqa: E402


class FoldZones(unittest.TestCase):
    def test_zone_dhcp_goes_back_into_its_lan_entry_RCFG62(self):
        doc = {"lan": [{"name": "lan", "address": "10.0.0.1/24"}, {"link": "guest", "address": "10.1.0.1/24"}],
               "zones": {"lan": {"dhcp": {"range": ["10.0.0.100", "10.0.0.199"]}}, "guest": {"dhcp": {"range": ["10.1.0.100", "10.1.0.199"]}}}}
        out = suitelib.fold_zones(doc)
        self.assertNotIn("zones", out)
        self.assertEqual(out["lan"][0]["dhcp"]["range"][0], "10.0.0.100")
        self.assertEqual(out["lan"][1]["dhcp"]["range"][0], "10.1.0.100")

    def test_v1_mapping_lan_and_dmzd_yml_wins(self):
        doc = {"lan": {"address": "10.0.0.1/24", "dhcp": {"range": ["old", "old"]}}, "zones": {"lan0": {"dhcp": {"range": ["new", "new"]}}}}
        self.assertEqual(suitelib.fold_zones(doc)["lan"]["dhcp"]["range"][0], "new")

    def test_unknown_zone_is_an_error(self):
        with self.assertRaises(ValueError):
            suitelib.fold_zones({"lan": [{"name": "lan"}], "zones": {"nope": {"dhcp": {}}}})

    def test_no_zones_is_unchanged(self):
        doc = {"lan": [{"name": "lan", "dhcp": {"range": ["a", "b"]}}]}
        self.assertEqual(suitelib.fold_zones(dict(doc)), doc)


if __name__ == "__main__":
    unittest.main()
