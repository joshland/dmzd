# SPDX-License-Identifier: GPL-2.0-only
"""The irtt probes across the failover, reboot and boot events of phases B, E, R, S, W and Z (tests/rig/irttblocks.py and the suites that use it): the wiring, with no rig
and no irtt binary."""
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))

import genwf  # noqa: E402
import irttblocks as IB  # noqa: E402
import suite_b  # noqa: E402
import suite_e  # noqa: E402
import suite_r  # noqa: E402
import suite_s  # noqa: E402
import suite_w  # noqa: E402


def ctx(node="cli1"):
    return types.SimpleNamespace(node=node, phase="X", data={}, t=mock.Mock())


class Probes(unittest.TestCase):
    def test_a_probe_in_a_namespace_runs_through_ip_netns_exec(self):
        for ns, head in ((None, ["irtt"]), ("lan", ["ip", "netns", "exec", "lan", "irtt"])):
            with self.subTest(ns=ns), mock.patch.dict(os.environ, {"IRTT": "irtt"}), mock.patch("subprocess.Popen") as po, mock.patch("os.makedirs"):
                IB.start_probes(ctx(), ["cli1", "cliw"], {"cli1": "10.0.0.2", "cliw": "10.0.0.9"}, "/nonexistent-dir", "voice", 56, ns=ns)
                cmd = po.call_args[0][0]
                self.assertEqual(cmd[:len(head)], head)
                self.assertIn("--local=10.0.0.2", cmd)
                self.assertEqual(cmd[-1], "10.0.0.9:2112")

    def test_a_window_is_ended_by_sigint(self):
        p = mock.Mock()
        p.poll.return_value = None
        IB.end_probes([p])
        p.send_signal.assert_called_once()

    def test_result_ids_and_job_log_tag(self):
        """TESTING.md: `<PHASE>.irtt.<event>.<profile>.<src>-<dst>`; Tests.rec adds the phase, the IRTT line carries it by `tag`."""
        c = ctx()
        rec = {"stats": {"packets_sent": 3, "packets_received": 3}, "round_trips": [{"seqno": i, "lost": "false", "delay": {"rtt": 1000000}, "ipdv": {"rtt": 10}} for i in range(3)]}
        with mock.patch("irttflow.load", return_value=rec), mock.patch("builtins.print") as pr:
            IB.verify(c, "irtt.failover.voice", ["cli1", "cliw"], {"cli1": "a", "cliw": "b"}, "/d", "voice", {"max_outage_ms": 45000}, 1, tag="B.irtt.failover.voice")
        self.assertEqual(c.t.rec.call_args[0][:2], ("irtt.failover.voice.cli1-cliw", "PASS"))
        self.assertTrue(pr.call_args_list[0][0][0].startswith("IRTT B.irtt.failover.voice.cli1-cliw "))


class Wiring(unittest.TestCase):
    def test_limits_are_the_named_constants(self):
        self.assertEqual((suite_b.IRTT_MAX_OUTAGE_MS, suite_w.IRTT_MAX_OUTAGE_MS, suite_s.IRTT_MAX_OUTAGE_MS), (45000,) * 3)
        self.assertEqual((suite_e.IRTT_MAX_OUTAGE_MS, suite_r.R_MAX_OUTAGE_MS), (120000, 120000))
        self.assertGreaterEqual(suite_r.Z_MAX_OUTAGE_MS, 120000)

    def test_blocks_carry_the_probe_start_and_end(self):
        names = {"R": [b.name for b in suite_r.blocks()], "Z": [b.name for b in suite_r.blocks_z()], "W": [b.name for b in suite_w.blocks()]}
        self.assertEqual([n for n in names["R"] if n.startswith("r-irtt")], ["r-irtt-server", "r-irtt-start", "r-irtt-end"])
        self.assertLess(names["R"].index("r-irtt-start"), names["R"].index("r3-sim"))
        self.assertGreater(names["R"].index("r-irtt-end"), names["R"].index("r7-settle"))
        self.assertLess(names["Z"].index("z-irtt-start"), names["Z"].index("z-arm"))     # the stream runs before hostb is armed and rebooted
        self.assertLess(names["W"].index("irtt-server"), names["W"].index("sw4-flow"))

    def test_e_probe_runs_beside_the_reboot_and_before_the_client(self):
        import yaml
        jobs = yaml.safe_load(genwf.build())["jobs"]
        self.assertEqual(jobs["e-probe"]["needs"], ["e-peek"])
        self.assertEqual(jobs["e-reboot"]["needs"], ["e-peek"])
        self.assertIn("e-probe", jobs["e-client"]["needs"])
        self.assertIn("c3-probe", jobs["e-probe"]["steps"][-1]["run"])

    def test_the_probe_unit_and_servers_are_cleaned(self):
        with mock.patch("suitelib.sh") as sh:
            IB.stop_units()
        self.assertIn(IB.PROBE_UNIT, sh.call_args[0][0])
        self.assertIn(IB.NS_UNIT, sh.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
