# SPDX-License-Identifier: GPL-2.0-only
"""Phase O (suite_o.py): four BGP peers in a routing zone, the judges and the wiring. Behaviour under test: R-RTG-5..8 (per-peer filters, standby prepend); the rig run is the proof."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rig"))
import genwf  # noqa: E402
import rigcfg  # noqa: E402
import suite  # noqa: E402
import suite_o as O  # noqa: E402

PROTOCOLS = """Name       Proto      Table      State  Since         Info
dmzbgp_peer1 BGP        ---        up     12:00:01.123  Established
dmzbgp_peer2 BGP        ---        up     12:00:02.123  Established
dmzbgp_peer3 BGP        ---        start  12:00:03.123  Active
dmzbgp_peer4 BGP        ---        up     12:00:04.123  Established
kernel1    Kernel     master4    up     12:00:00.001
"""


class JudgeTest(unittest.TestCase):
    def test_states_and_sinces(self):
        self.assertEqual(O.states(PROTOCOLS)["dmzbgp_peer3"], "Active")
        self.assertEqual(O.sinces(PROTOCOLS)["dmzbgp_peer1"], "12:00:01.123")
        self.assertNotIn("kernel1", O.states(PROTOCOLS))

    def test_sessions(self):
        ok, detail = O.judge_sessions(O.states(PROTOCOLS))
        self.assertFalse(ok)
        self.assertIn("dmzbgp_peer3", detail)
        self.assertTrue(O.judge_sessions({f"dmzbgp_peer{i}": "Established" for i in range(1, 5)})[0])

    def test_route_sources(self):
        text = "10.211.1.0/24 unicast [dmzbgp_peer1 12:00:01.1 from 192.168.17.31] * (100) [AS65101i]\n\tvia 192.168.17.31 on ens19\n" \
               "              unicast [dmzbgp_peer2 12:00:02.1 from 192.168.17.32] (100) [AS65102i]\n"
        self.assertEqual(O.route_sources(text), ["dmzbgp_peer1", "dmzbgp_peer2"])
        self.assertEqual(O.route_sources(""), [])

    def test_leaks(self):
        good = {p["far_net"]: [O.proto_name(p)] for p in O.PS}
        self.assertTrue(O.judge_leaks(good)[0])
        bad = dict(good)
        bad[O.PS[0]["far_net"]] = [O.proto_name(O.PS[0]), O.proto_name(O.PS[3])]    # peer4 leaked peer1's network and it was accepted
        ok, detail = O.judge_leaks(bad)
        self.assertFalse(ok)
        self.assertIn(O.PS[0]["far_net"], detail)
        self.assertFalse(O.judge_leaks({})[0])


class WiringTest(unittest.TestCase):
    def test_blocks_and_nodes(self):
        self.assertEqual([b.name for b in O.blocks()], ["apply", "sessions", "traffic", "failover", "failback", "final"])
        self.assertIn("O", suite.PHASE_NODES)
        self.assertIn("O", [p for p, _, _ in genwf.PHASES])
        self.assertIs(suite.load_phase("O"), O)
        for b in O.blocks():
            for node in b.funcs:
                self.assertIn(node, suite.PHASE_NODES["O"], b.name)

    def test_config_has_one_neighbor_per_peer(self):
        cfg = rigcfg.bgp_ha_multi("hosta", {"ens18": "02:00:00:00:00:01", "ens19": "02:00:00:00:00:02", "ens20": "02:00:00:00:00:03"}, len(O.PS))
        got = [n["name"] for n in cfg["routing"]["bgp"]["neighbors"]]
        self.assertEqual(got, [p["name"] for p in O.PS])
        self.assertEqual([O.proto_name(p) for p in O.PS], [f"dmzbgp_{n}" for n in got])


if __name__ == "__main__":
    unittest.main()
