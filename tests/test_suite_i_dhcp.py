# SPDX-License-Identifier: GPL-2.0-only
"""Q-CFG-12 (R-CFG-62): the rig block I4.dhcp-shared reads where each zone's dhcp sits, node.yml or dmzd.yml."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))

import suite_i  # noqa: E402


class DhcpPlacement(unittest.TestCase):
    def test_shared_only(self):
        self.assertEqual(suite_i.dhcp_placement("lan:\n  - name: lan\n    address: 10.0.0.1/24\n", "zones:\n  lan:\n    dhcp: {enabled: true}\n"),
                         {"node": [], "shared": ["lan"]})

    def test_left_in_node(self):
        self.assertEqual(suite_i.dhcp_placement("lan:\n  name: guest\n  dhcp: {enabled: true}\n", "hostname: x\n"), {"node": ["guest"], "shared": []})

    def test_unreadable(self):
        self.assertEqual(suite_i.dhcp_placement("lan: [", "zones: {}\n")["node"], ["unreadable"])


if __name__ == "__main__":
    unittest.main()
