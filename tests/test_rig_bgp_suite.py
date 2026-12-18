# SPDX-License-Identifier: GPL-2.0-only
"""Phase Y (tests/rig/suite_y.py): the pure judges, the wiring into the single-node lane, and the DUT documents it applies."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import genwf  # noqa: E402
import rigcfg  # noqa: E402
import suite  # noqa: E402
import suite_y as Y  # noqa: E402

MACS = {"ens18": "02:00:00:00:00:01", "ens19": "02:00:00:00:00:02"}


class Judges(unittest.TestCase):
    def test_protocol_state(self):
        txt = "Name       Proto      Table      State  Since         Info\ndmzbgp_core BGP        ---        up     12:00:01.000  Established\n"
        self.assertEqual(Y.protocol_state(txt), "Established")
        self.assertIsNone(Y.protocol_state(txt, "other"))
        self.assertIsNone(Y.protocol_state(""))

    def test_kernel_routes_via(self):
        ip = "10.200.1.0/24 via 192.168.88.31 dev ens19 proto bird\n10.200.2.0/24 via 192.168.88.31 dev ens19 proto bird\n192.168.88.0/24 dev ens19 proto kernel\ndefault via 10.77.5.1 dev ens18\n"
        self.assertEqual(Y.kernel_routes_via(ip, "192.168.88.31"), {"10.200.1.0/24", "10.200.2.0/24"})
        self.assertTrue(Y.has_route(ip, "10.200.1.0/24"))
        self.assertFalse(Y.has_route(ip, "10.200.9.0/24"))

    def test_import_filtered(self):
        txt = "  Channel ipv4\n    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted\n      Import updates:              3          0          1          0          0          0          2\n"
        self.assertEqual(Y.import_filtered(txt), 1)
        self.assertIsNone(Y.import_filtered("nothing"))

    def test_bird_memory(self):
        self.assertEqual(Y.bird_memory_kb("Total                   2048 kB"), 2048.0)
        self.assertEqual(Y.bird_memory_kb("Total   2 MB"), 2048.0)
        self.assertIsNone(Y.bird_memory_kb("nothing"))

    def test_wait_until(self):
        self.assertTrue(Y.wait_until(lambda: True, 1)[0])
        ok, secs = Y.wait_until(lambda: False, 0.2, 0.05)
        self.assertFalse(ok)
        self.assertGreaterEqual(secs, 0.2)


class Wiring(unittest.TestCase):
    def test_single_lane_only(self):
        self.assertIn("Y", suite.SINGLE_PHASE_NODES)
        self.assertEqual(suite.SINGLE_PHASE_NODES["Y"], ["hostc", "cli2", "clic"])
        self.assertNotIn("Y", suite.PHASE_NODES)
        self.assertIn("Y", [p for p, _, _ in genwf.SINGLE_PHASES])
        self.assertNotIn("Y", [p for p, _, _ in genwf.PHASES])
        self.assertIs(suite.load_phase("Y"), Y)
        wf = open(os.path.join(ROOT, ".forgejo", "workflows", "rig-single-suite.yml")).read()
        self.assertIn("--phase Y --node cli2", wf)
        self.assertNotIn("--phase Y", open(os.path.join(ROOT, ".forgejo", "workflows", "rig-suite.yml")).read())

    def test_blocks_name_only_the_lane_nodes_and_are_unique(self):
        names = [b.name for b in Y.blocks()]
        self.assertEqual(len(names), len(set(names)))
        for b in Y.blocks():
            for node in b.funcs:
                self.assertIn(node, suite.SINGLE_PHASE_NODES["Y"], b.name)
        self.assertEqual(names[0], "apply")
        self.assertEqual(names[-1], "final")

    def test_partners(self):
        self.assertEqual(sorted(Y.PARTNERS), sorted(suite.SINGLE_PHASE_NODES["Y"]))


class Documents(unittest.TestCase):
    def test_bgp_document_shape(self):
        cfg = rigcfg.bgp("hostc", MACS)
        self.assertEqual(cfg["schema_version"], 2)
        n = cfg["routing"]["bgp"]["neighbors"][0]
        self.assertEqual((n["address"], n["asn"], n["source"]), (Y.CORE_IP, 65100, "ens19"))
        self.assertEqual([r["match"] for r in cfg["routing"]["filters"][0]["rules"]], list(rigcfg.BGP_PERMITTED))
        self.assertTrue(n["default_originate"])          # the field shape is the default (owner 2026-11-25)
        self.assertNotIn("default_originate", rigcfg.bgp("hostc", MACS, default_originate=False)["routing"]["bgp"]["neighbors"][0])
        self.assertEqual(cfg["lan"]["remote_networks"], list(rigcfg.BGP_PERMITTED))   # R-NAT-7: the far networks are translated to the WAN
        self.assertEqual(len(rigcfg.bgp("hostc", MACS, scale=True)["routing"]["filters"][0]["rules"]), 3)
        # run 1777: the zone's remote networks bound the import (R-RTG-16) and the neighbor's limit must hold them all (R-RTG-13)
        big = rigcfg.bgp("hostc", MACS, scale=True)
        self.assertIn("10.224.0.0/12", big["lan"]["remote_networks"])
        self.assertGreater(big["routing"]["bgp"]["neighbors"][0]["max_prefixes"], Y.SCALE_N)
        self.assertNotIn("10.224.0.0/12", rigcfg.bgp("hostc", MACS)["lan"]["remote_networks"])
        self.assertEqual(rigcfg.bgp("hostc", MACS, neighbor_asn=65199)["routing"]["bgp"]["neighbors"][0]["asn"], 65199)

    def test_documents_validate_with_the_real_validator(self):
        import yaml
        import tempfile
        dmzctl = os.environ.get("DMZCTL") or subprocess.run(["bash", "-c", "command -v dmzctl"], capture_output=True, text=True).stdout.strip()
        if not dmzctl:
            self.skipTest("no dmzctl on PATH (set DMZCTL)")
        for kw in ({}, {"default_originate": False}, {"scale": True}, {"permitted": ("10.200.1.0/24",)}):
            with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
                yaml.safe_dump(rigcfg.bgp("hostc", MACS, **kw), fh, sort_keys=False)
            try:
                r = subprocess.run([dmzctl, "validate", fh.name], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{kw}: {r.stdout}{r.stderr}")
            finally:
                os.unlink(fh.name)

    def test_the_scale_filter_covers_every_announced_prefix(self):
        import ipaddress
        net = ipaddress.ip_network(rigcfg.bgp("hostc", MACS, scale=True)["routing"]["filters"][0]["rules"][2]["match"])
        import bgpfix
        for p in bgpfix.scale_announce(Y.SCALE_N):
            self.assertTrue(ipaddress.ip_network(p).subnet_of(net), p)


if __name__ == "__main__":
    unittest.main()


import suite_h as H  # noqa: E402


class PairJudges(unittest.TestCase):
    ROUTES = """BIRD 3.4.0 ready.
Table master4:
10.200.1.0/24        unicast [hostb 12:00:05.000 from 192.168.17.3] (100) [AS65001i]
	via 192.168.17.1 on bgpcore0
	bgp_origin: IGP
	bgp_path: 65001 65001 65001
                     unicast [hosta 12:00:01.000 from 192.168.17.2] * (100) [AS65001i]
	via 192.168.17.1 on bgpcore0
	bgp_origin: IGP
	bgp_path: 65001
"""

    def test_best_and_lengths(self):
        self.assertEqual(H.best_path_peer(self.ROUTES), "hosta")
        self.assertEqual(H.path_lengths(self.ROUTES), {"hostb": 3, "hosta": 1})
        self.assertIsNone(H.best_path_peer(""))

    def test_since_and_state(self):
        txt = "Name       Proto      Table      State  Since         Info\ndmzbgp_core BGP        ---        up     12:00:01.000  Established\n"
        self.assertEqual(H.protocol_since(txt), "12:00:01.000")
        self.assertEqual(H.protocol_state_of(txt), "Established")

    def test_longest_gap(self):
        recs = [(0.0, True), (0.25, True), (0.5, None), (0.75, None), (4.0, True), (4.25, True)]
        self.assertAlmostEqual(H.longest_gap(recs), 3.75)
        self.assertEqual(H.longest_gap([(0.0, True), (0.25, True)]), 0.25)
        self.assertEqual(H.longest_gap([]), 0.0)

    def test_role_standby(self):
        self.assertTrue(H.role_standby("define DMZ_STANDBY = true;\n"))
        self.assertFalse(H.role_standby("define DMZ_STANDBY = false;"))
        self.assertIsNone(H.role_standby(""))

    def test_wiring(self):
        self.assertEqual([b.name for b in H.blocks()], ["apply", "sessions", "default", "traffic", "failover", "failback", "final"])
        self.assertIn("H", suite.PHASE_NODES)
        self.assertIn("H", [p for p, _, _ in genwf.PHASES])
        self.assertIs(suite.load_phase("H"), H)
        for b in H.blocks():
            for node in b.funcs:
                self.assertIn(node, suite.PHASE_NODES["H"], b.name)

    def test_pair_documents(self):
        for node, addr in (("hosta", "192.168.17.2/24"), ("hostb", "192.168.17.3/24")):
            cfg = rigcfg.bgp_ha(node, {"ens18": "02:00:00:00:00:01", "ens19": "02:00:00:00:00:02", "ens20": "02:00:00:00:00:03"})
            self.assertEqual(cfg["lan"]["address"], addr)
            self.assertTrue(cfg["ha"]["enabled"])
            self.assertEqual(cfg["routing"]["bgp"]["neighbors"][0]["address"], H.CORE_IP)
            self.assertEqual(cfg["routing"]["router_id"], addr.split("/")[0])


class SharedWanPortTest(unittest.TestCase):
    """Phase H on rig SA (the shared-WAN pair): the first field site is shared-ha with internal BGP, and no rig had run BGP on one (docs/ci/testing-phases.md)."""

    MACS = {"ens18": "02:00:00:00:00:01", "ens19": "02:00:00:00:00:02", "ens20": "02:00:00:00:00:03"}

    def test_bgp_ha_shared_document(self):
        for node, addr in (("hosta", "192.168.17.2/24"), ("hostb", "192.168.17.3/24")):
            cfg = rigcfg.bgp_ha_shared(node, self.MACS)
            self.assertTrue(cfg["ha"]["wan"]["shared"], node)
            self.assertEqual(cfg["ha"]["takeback"], {"mode": "manual"})
            self.assertEqual(cfg["lan"]["address"], addr)
            nb = cfg["routing"]["bgp"]["neighbors"][0]
            self.assertEqual(nb["address"], H.CORE_IP)
            self.assertEqual(nb["source"], cfg["lan"]["name"])
            self.assertEqual(cfg["routing"]["router_id"], addr.split("/")[0])
            self.assertEqual(cfg["routing"]["filters"], rigcfg.bgp_ha(node, self.MACS)["routing"]["filters"])

    def test_sa_blocks_and_nodes(self):
        sa = H.blocks(sa=True)
        names = [b.name for b in sa]
        self.assertEqual(names[:4], ["sw0", "fixture", "apply", "sw1"])
        self.assertEqual(names[-6:], ["sessions", "default", "traffic", "failover", "failback", "final"])
        for b in sa:
            for node in b.funcs:
                self.assertIn(node, suite.SA_PHASE_NODES["H"], b.name)
        self.assertEqual([b.name for b in H.blocks(sa=False)], ["apply", "sessions", "default", "traffic", "failover", "failback", "final"])
        self.assertIn("H", [p for p, _, _ in genwf.SA_PHASES])

    def test_far_wan_target_is_beyond_each_rigs_wan(self):
        # run 906: on rig-sa the coordinator is on the pair's underlay (a connected network), so a far host's ping never crossed the shared WAN's NAT
        self.assertEqual(H.far_target(sa=False), H.L.COORD_HOST)
        self.assertEqual(H.far_target(sa=True), "203.0.113.10")
        self.assertNotEqual(H.far_target(sa=True), H.L.COORD_HOST)
