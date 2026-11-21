# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/migrate_flow.py: the pure parts (the rig runs the rest on rig 1b)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "rig"))
import migrate_flow as F  # noqa: E402

LINK = json.dumps([{"ifname": "lo", "link_type": "loopback", "address": "00:00:00:00:00:00"},
                   {"ifname": "ens18", "link_type": "ether", "address": "BC:24:11:00:00:18"},
                   {"ifname": "ens19", "link_type": "ether", "address": "bc:24:11:00:00:19"},
                   {"ifname": "ens20", "link_type": "ether", "address": "bc:24:11:00:00:20"},
                   {"ifname": "wg0", "link_type": "none"}])


class MigrateFlow(unittest.TestCase):
    def test_nic_macs_keeps_only_ethernet(self):
        self.assertEqual(F.nic_macs(LINK), {"ens18": "bc:24:11:00:00:18", "ens19": "bc:24:11:00:00:19", "ens20": "bc:24:11:00:00:20"})

    def test_args_map_the_export_devices_to_this_nodes_nics(self):
        m = F.nic_macs(LINK)
        v = F.migrate_args(m, "vlan")
        self.assertIn("vtnet0=bc:24:11:00:00:18", v)
        self.assertIn("vtnet1=bc:24:11:00:00:19", v)
        self.assertEqual(v[v.index("--ha-vlan") + 1], "99")
        self.assertNotIn("--ha-mac", v)
        d = F.migrate_args(m, "dedicated")
        self.assertEqual(d[d.index("--ha-mac") + 1], "bc:24:11:00:00:20")
        self.assertNotIn("--ha-vlan", d)

    def test_expected_text_matches_what_the_converter_writes(self):
        # the same expectations as the converter's own tests (R-MIG-13, R-MIG-14): a drift between the two shows here
        names = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "internal", "migrate", "opnsense", "names_test.go")).read()
        for w in ("- name: ha0\\n  kind: vlan\\n  parent: lan0\\n  id: 99", "kind: vlan\\n    vlan: 99"):
            self.assertIn(w, names)


if __name__ == "__main__":
    unittest.main()
