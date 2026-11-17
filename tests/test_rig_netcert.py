# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/netcert.py and rig-netcert.yml: the plan (addresses, segments), that the management NIC is never used, and that the workflow runs on exactly the nodes of the plan."""
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import netcert  # noqa: E402
import rignames  # noqa: E402


class Plan(unittest.TestCase):
    def setUp(self):
        self.cfg = netcert.load()
        self.pl = netcert.plan(self.cfg)

    def test_no_address_twice_on_a_node_and_none_twice_in_a_segment(self):
        seen = {}
        for seg, d in self.pl.items():
            addrs = []
            for node, e in d["members"].items():
                addrs += [e["plain"]] + list(e["vlan"].values())
                self.assertNotIn(node + e["nic"], seen, f"{node} {e['nic']} is in two segments")
                seen[node + e["nic"]] = seg
            plain = [a for a in addrs if a.startswith("10.199.")]
            self.assertEqual(len(plain), len(set(plain)), seg)
            self.assertEqual(len(addrs), len(set(addrs)), seg)

    def test_the_management_nic_is_refused(self):
        bad = {"segments": [{"name": "x", "members": {"hosta": "ens18", "hostb": "ens19"}}], "vlans": [10]}
        with self.assertRaises(ValueError):
            netcert.plan(bad)

    def test_no_segment_in_the_file_uses_the_management_nic(self):
        for seg in self.cfg["segments"]:
            self.assertNotIn("ens18", seg["members"].values(), seg["name"])

    def test_the_isolation_pair_shares_a_subnet_with_different_tags(self):
        for seg, d in self.pl.items():
            ms = sorted(d["members"].values(), key=lambda e: e["i"])
            if len(ms) < 2:
                continue
            (va, aa), (vb, ab) = ms[0]["iso"], ms[1]["iso"]
            self.assertNotEqual(va, vb)
            self.assertEqual(aa.rsplit(".", 2)[0], ab.rsplit(".", 2)[0], seg)   # 10.40.s
            self.assertNotEqual(aa, ab)

    def test_rig_1_matches_rig_json(self):
        rig = json.load(open(os.path.join(ROOT, "tests", "rig", "rig.json")))
        for seg, net in (("rig1-isonet1", "isonet1"), ("rig1-vlantrunk", "vlantrunk"), ("rig1-isomesh", "isomesh"), ("rig2-isonet2", "isonet2")):
            want = {n: nic for n, d in rig["nodes"].items() for nic, nn in d["nics"].items() if nn == net}
            got = {n: e["nic"] for n, e in self.pl[seg]["members"].items()}
            self.assertEqual(got, want, seg)

    def test_the_workflow_runs_on_exactly_the_nodes_of_the_plan(self):
        text = open(os.path.join(ROOT, ".forgejo", "workflows", "rig-netcert.yml")).read()
        nodes = {n for d in self.pl.values() for n in d["members"]}
        lists = re.findall(r"include:\n((?:\s+- \{node: [^\n]+\n)+)", text)
        self.assertEqual(len(lists), 3, "setup, test and cleanup")
        for lst in lists:
            got = dict(re.findall(r"node: ([a-z0-9-]+), label: ([a-z0-9-]+)", lst))
            self.assertEqual(set(got), nodes)
            self.assertEqual(got, {n: rignames.runner_label(n) for n in nodes})        # runs-on is the new host name
        self.assertIn("if: always()", text)                       # the cleanup runs after a failed test
        self.assertIn("needs: [setup, test]", text)

    def test_the_ping_summary_is_parsed(self):
        self.assertEqual(netcert.ping_received("3 packets transmitted, 3 received, 0% packet loss, time 400ms"), (3, 3))
        self.assertEqual(netcert.ping_received("3 packets transmitted, 0 received, 100% packet loss"), (3, 0))
        self.assertEqual(netcert.ping_received("ping: connect: Network is unreachable"), (0, 0))


if __name__ == "__main__":
    unittest.main()
