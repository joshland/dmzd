# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/tcpflows.py: the analysis of a per-flow record (dead flows, gaps, limits) on synthetic records, and a loopback run."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "rig"))
import tcpflows as T  # noqa: E402


def doc(flows, seconds=60, pace=1.0):
    return {"start": 1000.0, "end": 1000.0 + seconds, "pace": pace, "records": flows}


def alive(i, seconds=60, pace=1.0, hole=None):
    """A flow that echoes every `pace` seconds; hole=(from, to) drops the echoes in between (an outage)."""
    e = [1000.0 + k * pace for k in range(int(seconds / pace))]
    if hole:
        e = [t for t in e if not (1000.0 + hole[0] <= t < 1000.0 + hole[1])]
    return {"flow": i, "opened": True, "echoes": e, "error": ""}


class TcpFlows(unittest.TestCase):
    def test_a_healthy_run_has_no_dead_flow_and_a_gap_of_one_pace(self):
        res = T.analyze(doc([alive(i) for i in range(10)]))
        self.assertEqual((res["dead"], res["alive"]), (0, 10))
        self.assertLessEqual(res["gap_ms_max"], 1000)
        self.assertEqual(T.judge(res), [])

    def test_an_outage_that_ends_is_a_gap_not_a_dead_flow(self):
        res = T.analyze(doc([alive(i, hole=(20, 24)) for i in range(5)]))
        self.assertEqual(res["dead"], 0)
        self.assertEqual(res["gap_ms_max"], 5000)
        self.assertEqual(T.judge(res), [])                       # the default limit is 5 s
        self.assertEqual(len(T.judge(res, {"max_gap_ms": 3000})), 1)

    def test_a_reset_flow_is_dead_and_named(self):
        bad = alive(2, seconds=30)
        bad["error"] = "reset"
        res = T.analyze(doc([alive(0), alive(1), bad]))
        self.assertEqual((res["dead"], res["alive"]), (1, 2))
        self.assertIn("dead flows 1 > 0", T.judge(res)[0])
        self.assertIn("#2 reset", T.summary(res))

    def test_silence_to_the_end_of_the_run_is_dead_without_an_error(self):
        res = T.analyze(doc([alive(0, seconds=60), alive(1, seconds=20)]))
        self.assertEqual(res["dead"], 1)
        self.assertTrue(res["per_flow"][1]["dead"])
        self.assertGreaterEqual(res["per_flow"][1]["gap_ms"], 40000)

    def test_a_flow_that_never_opened_is_dead(self):
        res = T.analyze(doc([{"flow": 0, "opened": False, "echoes": [], "error": "connect: refused"}]))
        self.assertEqual(res["dead"], 1)

    def test_limits_are_read_as_numbers(self):
        self.assertEqual(T._limits(["max_dead=2", "max_gap_ms=1500"]), {"max_dead": 2, "max_gap_ms": 1500})

    def test_loopback_flows_survive_and_echo(self):
        stop = threading.Event()
        th = threading.Thread(target=T.serve, args=("127.0.0.1:25914", 0.3, stop), daemon=True)
        th.start()
        time.sleep(0.3)
        try:
            d = T.probe("127.0.0.1", 25914, flows=4, seconds=2, pace=0.2)
        finally:
            stop.set()
        res = T.analyze(d)
        self.assertEqual((res["flows"], res["dead"]), (4, 0), T.summary(res))
        self.assertTrue(all(p["echoes"] >= 5 for p in res["per_flow"]))


if __name__ == "__main__":
    unittest.main()
