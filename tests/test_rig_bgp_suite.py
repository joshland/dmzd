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
        self.assertNotIn("default_originate", n)
        self.assertTrue(rigcfg.bgp("hostc", MACS, default_originate=True)["routing"]["bgp"]["neighbors"][0]["default_originate"])
        self.assertEqual(len(rigcfg.bgp("hostc", MACS, scale=True)["routing"]["filters"][0]["rules"]), 3)
        self.assertEqual(rigcfg.bgp("hostc", MACS, neighbor_asn=65199)["routing"]["bgp"]["neighbors"][0]["asn"], 65199)

    def test_documents_validate_with_the_real_validator(self):
        import yaml
        import tempfile
        dmzctl = os.environ.get("DMZCTL") or subprocess.run(["bash", "-c", "command -v dmzctl"], capture_output=True, text=True).stdout.strip()
        if not dmzctl:
            self.skipTest("no dmzctl on PATH (set DMZCTL)")
        for kw in ({}, {"default_originate": True}, {"scale": True}, {"permitted": ("10.200.1.0/24",)}):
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
