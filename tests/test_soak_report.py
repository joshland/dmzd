# SPDX-License-Identifier: GPL-2.0-only
"""tools/soak_report.py on a synthetic job log (no network)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import soak_report as sr  # noqa: E402

COLS = ["t", "rss_dmzd", "fd_dmzd", "cpu_dmzd", "thr_dmzd", "rss_kresd", "fd_kresd", "cpu_kresd", "thr_kresd",
        "mem_avail_kb", "swap_used_kb", "ct_count", "ct_max", "load1", "ha_state", "nft_bytes"]


def csv_text(n=10, base=1000000):
    out = [",".join(COLS)]
    for i in range(n):
        out.append(",".join(str(x) for x in (base + i * 30, 10000 + i * 100, 20 + i % 3, i * 300, 8 + i % 2, 5000, 10, i * 30 if i < 6 else 10, 4,
                                             900000 - i * 1000, 0, 100 * i, 1000, 0.5, "MASTER" if i < 5 else "BACKUP", 4096)))
    return "\n".join(out)


def log(node="hosta"):
    ts = "2026-11-10T01:00:00.1234567Z "
    lines = ["noise", "--- samples hosta: 10 rows in /x.csv", f"--- samples-csv BEGIN {node}"] + csv_text().split("\n") + [f"--- samples-csv END {node}"]
    lines += [f"--- soak verdict {node}"] + json.dumps({"rows": 10, "problems": ["x RSS grew"]}, indent=1).split("\n")
    lines += [f"TEST S.S.rss-fd FAIL [{node}] x grew", f"TEST S.S.memory PASS [{node}] fine", f"event 0 soft on {node} at 1000100", "TEST P.other PASS [hosta] no"]
    return "\n".join(ts + ln for ln in lines) + "\n"


class Report(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "run-7", "jobs"))
        with open(os.path.join(self.d, "run-7", "jobs", "s.log"), "w") as fh:
            fh.write(log())

    def test_parse_strips_timestamps_and_finds_blocks_verdict_tests_events(self):
        d = sr.parse_log(log())
        self.assertEqual(len(d["blocks"]["hosta"]), 10)
        self.assertEqual(d["blocks"]["hosta"][0]["t"], "1000000")
        self.assertEqual(d["verdicts"]["hosta"]["problems"], ["x RSS grew"])
        self.assertEqual([t[0] for t in d["tests"]], ["S.S.rss-fd", "S.S.memory"])
        self.assertEqual(d["events"], [("0", "soft", "hosta", 1000100)])

    def test_stats(self):
        s = sr.stats(sr.load([os.path.join(self.d, "run-7")])[0])
        self.assertEqual(s["rows"], 10)
        self.assertEqual(s["duration_s"], 270)
        dm = s["daemons"]["dmzd"]
        self.assertEqual((dm["rss_first"], dm["rss_last"], dm["rss_peak"]), (10000, 10900, 10900))
        self.assertAlmostEqual(dm["growth_pct"], 9.0)
        self.assertAlmostEqual(dm["cpu_s"], 27.0)                       # 2700 ticks
        self.assertAlmostEqual(dm["cpu_pct"], 10.0)
        self.assertEqual(dm["thr_peak"], 9)
        self.assertAlmostEqual(s["daemons"]["kresd"]["cpu_s"], 1.5 + 0.1)   # the drop at row 6 (a restart) counts the new value
        self.assertEqual(s["ct_peak"], 900)
        self.assertAlmostEqual(s["ct_headroom_pct"], 10.0)
        self.assertEqual(len(s["ha"]), 1)
        self.assertEqual(s["ha"][0][1:3], ("MASTER", "BACKUP"))

    def test_markdown_and_comparison(self):
        items = sr.load([os.path.join(self.d, "run-7")])
        md = sr.report(items)
        self.assertIn("## run-7 / hosta", md)
        self.assertIn("MASTER to BACKUP", md)
        self.assertIn("S.S.rss-fd | FAIL", md)
        self.assertIn("#0 soft", md)
        self.assertNotIn("## Comparison", md)
        self.assertIn("## Comparison", sr.report(items + items))

    def test_old_rows_without_new_columns_still_report(self):
        rows = [{"t": str(i * 30), "rss_dmzd": "100", "fd_dmzd": "5", "mem_avail_kb": "10", "swap_used_kb": "0", "ct_count": "1", "ct_max": "10",
                 "ha_state": "", "nft_bytes": ""} for i in range(4)]
        md = sr.report([{"label": "r", "node": "n", "rows": rows, "verdict": None, "tests": [], "events": []}])
        self.assertIn("| dmzd |", md)

    def test_spark(self):
        self.assertEqual(sr.spark([1, 2, 3, 4, 5, 6, 7, 8]), "▁▂▃▄▅▆▇█")
        self.assertEqual(sr.spark([3, 3]), "▁▁")
        self.assertEqual(len(sr.spark(list(range(500)), width=20)), 20)

    def test_cli_writes_markdown_and_svgs(self):
        out, svg = os.path.join(self.d, "r.md"), os.path.join(self.d, "svg")
        self.assertEqual(sr.main([os.path.join(self.d, "run-7"), "--out", out, "--svg", svg]), 0)
        self.assertIn("# Soak report", open(out).read())
        names = sorted(os.listdir(svg))
        self.assertEqual(names, [f"run-7_hosta_{k}.svg" for k in ("conntrack", "cpu", "memavail", "rss")])
        body = open(os.path.join(svg, names[3])).read()
        self.assertTrue(body.startswith("<svg") and "<polyline" in body and "dmzd" in body)


if __name__ == "__main__":
    unittest.main()
