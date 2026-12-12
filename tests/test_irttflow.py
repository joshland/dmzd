# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/irttflow.py: the analysis of an irtt record (outage runs, direction, percentiles, limits) on a synthetic record, and a loopback run when
an irtt binary exists ($IRTT or PATH)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "rig"))
import irttflow as F  # noqa: E402


def record(n=500, lost=None, interval_ns=20_000_000, rtt_ns=1_000_000, jitter_at=None):
    """A synthetic irtt JSON: n round trips; lost maps seqno -> 'true' | 'true_up' | 'true_down'."""
    lost = lost or {}
    rts = []
    t0 = 1_700_000_000_000_000_000
    for i in range(n):
        rt = {"seqno": i, "lost": lost.get(i, "false"), "timestamps": {"client": {"send": {"wall": t0 + i * interval_ns}}}}
        if i not in lost:
            rt["delay"] = {"rtt": rtt_ns + (40_000_000 if jitter_at == i else 0), "send": 500_000, "receive": 500_000}
            rt["ipdv"] = {"rtt": 40_000_000 if jitter_at == i else 1000} if i else {}
        rts.append(rt)
    got = n - len(lost)
    return {"stats": {"packets_sent": n, "packets_received": got, "packet_loss_percent": 100.0 * len(lost) / n, "upstream_loss_percent": 0.0,
                      "downstream_loss_percent": 0.0, "duplicates": 0, "late_packets": 0, "timer_miss_percent": 0.0}, "round_trips": rts}


class IrttFlow(unittest.TestCase):
    def test_clean_run_meets_the_steady_limits(self):
        res = F.analyze(record(), "voice")
        self.assertEqual(res["outages"], [])
        self.assertEqual(F.judge(res, F.STEADY["voice"]), [])

    def test_an_outage_is_measured_in_milliseconds_and_by_direction(self):
        lost = {i: "true_up" for i in range(100, 125)}
        lost.update({i: "true_down" for i in range(125, 130)})
        res = F.analyze(record(lost=lost), "voice")
        self.assertEqual(len(res["outages"]), 1)
        o = res["outages"][0]
        self.assertEqual((o["packets"], o["up"], o["down"], o["ms"]), (30, 25, 5, 600.0))
        self.assertAlmostEqual(o["start_s"], 2.0, places=2)
        self.assertEqual(res["longest_outage_ms"], 600.0)
        bad = F.judge(res, F.STEADY["voice"])
        self.assertTrue(any("outage" in b for b in bad), bad)
        self.assertTrue(any("loss" in b for b in bad), bad)

    def test_two_separate_outages_and_one_at_the_tail(self):
        res = F.analyze(record(lost={**{i: "true" for i in range(10, 12)}, **{i: "true" for i in range(498, 500)}}), "voice")
        self.assertEqual([o["packets"] for o in res["outages"]], [2, 2])

    def test_jitter_and_rtt_percentiles(self):
        res = F.analyze(record(jitter_at=250), "voice")
        self.assertGreater(res["jitter_ms"]["max"], 39)
        self.assertLess(res["jitter_ms"]["p99"], 1)          # one spike in 500 is under the 99th percentile
        bad = F.judge(res, {"max_jitter_p99_ms": 0.0001, "max_rtt_p99_ms": 0.5})
        self.assertTrue(any("jitter" in b for b in bad) and any("rtt" in b for b in bad), bad)

    def test_a_missing_record_is_an_error_not_a_pass(self):
        res = F.analyze({}, "voice")
        self.assertIn("error", res)
        self.assertEqual(F.judge(res, F.STEADY["voice"]), ["no irtt record"])

    def test_the_commands(self):
        c = F.client_cmd("10.1.2.3", "voice", 60, "/tmp/x.json", local="10.9.9.9", dscp=46)
        self.assertEqual(c[c.index("-i") + 1], "20ms")
        self.assertEqual(c[c.index("-l") + 1], "172")
        self.assertIn("10.1.2.3:2112", c)
        self.assertIn("--local=10.9.9.9", c)            # irtt wants --name=value; "--local ADDR" fails with "flag needs an argument"
        self.assertIn("--dscp=46", c)
        self.assertEqual(F.server_cmd()[-3:], ["-b", ":2112", "--set-src-ip"])  # report-122

    @unittest.skipUnless(F.binary(), "no irtt binary")
    def test_loopback_run(self):
        self.assertEqual(F.selftest(), 0)


if __name__ == "__main__":
    unittest.main()
