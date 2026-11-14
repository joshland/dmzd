# SPDX-License-Identifier: GPL-2.0-only
"""tools/timing_report.py on a synthetic job log and a fake Loki (no network, no token)."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import timing_report as TR  # noqa: E402

TS = "2026-11-14T10:00:00.1234567Z "


def log(vals):
    lines = ["noise", "TEST Z.B1.keepalived PASS [hostb] keepalived 12.3 s"]
    lines += [f"TIMING Z.B1.keepalived hostb {vals[0]}", f"TIMING Z.B1.ready hostb {vals[1]}", f"TIMING R.R4.fault hostb {vals[2]}"]
    return "\n".join(TS + ln for ln in lines) + "\n"


def write_run(root, name, vals):
    d = os.path.join(root, name, "jobs")
    os.makedirs(d)
    with open(os.path.join(d, "z1-verify.log"), "w") as fh:
        fh.write(log(vals))
    return os.path.join(root, name)


class JobLogs(unittest.TestCase):
    def test_parse_strips_the_timestamp_and_ignores_other_lines(self):
        rows = TR.parse_log(log((12.3, 45.6, 1.5)))
        self.assertEqual([(r["phase"], r["id"], r["node"], r["seconds"]) for r in rows],
                         [("Z", "B1.keepalived", "hostb", 12.3), ("Z", "B1.ready", "hostb", 45.6), ("R", "R4.fault", "hostb", 1.5)])

    def test_one_run_is_a_value_table(self):
        with tempfile.TemporaryDirectory() as d:
            md = TR.table(TR.load_logs([write_run(d, "run-5", (12.3, 45.6, 1.5))]))
        self.assertIn("| id | node | seconds |", md)
        self.assertIn("| Z.B1.keepalived | hostb | 12.3 |", md)
        self.assertIn("| R.R4.fault | hostb | 1.5 |", md)

    def test_several_runs_give_min_median_max(self):
        with tempfile.TemporaryDirectory() as d:
            runs = TR.load_logs([write_run(d, "run-5", (10.0, 40.0, 1.0)), write_run(d, "run-6", (20.0, 50.0, 3.0)), write_run(d, "run-7", (30.0, 60.0, 2.0))])
            md = TR.table(runs)
        self.assertIn("| id | node | n | min s | median s | max s |", md)
        self.assertIn("| Z.B1.keepalived | hostb | 3 | 10.0 | 20.0 | 30.0 |", md)
        self.assertIn("| R.R4.fault | hostb | 3 | 1.0 | 2.0 | 3.0 |", md)
        self.assertIn("run-5, run-6, run-7", md)

    def test_the_same_line_twice_counts_once(self):
        rows = TR.parse_log(log((1.0, 2.0, 3.0)) + log((1.0, 2.0, 3.0)))
        self.assertEqual(len(rows), 6)
        self.assertEqual(len(TR.dedupe(rows)), 3)

    def test_empty(self):
        self.assertIn("No TIMING lines", TR.table({}))

    def test_main_reads_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.md")
            rc = TR.main([write_run(d, "run-5", (12.3, 45.6, 1.5)), "--out", out])
            self.assertEqual(rc, 0)
            self.assertIn("Z.B1.ready", open(out).read())


class FakeLoki:
    """tools/loki.py's three functions, with one stream of rig-timing lines (and one foreign line)."""

    def __init__(self):
        self.queries = []

    def span(self, a):
        return 1, 2

    def env(self):
        return {"GRAFANA_URL": "http://x", "TOKEN": "SECRET-TOKEN-VALUE"}

    def get(self, e, path, **q):
        self.queries.append(q)
        lines = ["phase=Z id=B1.keepalived node=hostb run=321 sha=1a2b3c4d seconds=12.30 milestone=keepalived boot_id=b1",
                 "phase=Z id=B1.keepalived node=hostb run=321 sha=1a2b3c4d seconds=12.30 milestone=keepalived boot_id=b1",      # the job's copy of the probe's line
                 "phase=Z id=B1.ready node=hostb run=321 sha=1a2b3c4d seconds=45.60 milestone=ready boot_id=b1",
                 "phase=R id=R4.fault node=hostb run=322 sha=1a2b3c4d seconds=1.50 milestone=fault boot_id=b2",
                 "unrelated journal line"]
        return {"result": [{"stream": {"host": "hostb"}, "values": [[str(i), ln] for i, ln in enumerate(lines)]}]}


class Loki(unittest.TestCase):
    def test_query_is_the_syslog_identifier_selector_with_the_run_filter(self):
        self.assertEqual(TR.build_query(), '{rig="dmz", syslog_identifier="rig-timing"}')
        self.assertEqual(TR.build_query("321"), '{rig="dmz", syslog_identifier="rig-timing"} |= "run=321 "')

    def test_fetch_groups_by_run_and_dedupes(self):
        fl = FakeLoki()
        runs = TR.fetch_loki(run=None, since="2h", loki=fl)
        self.assertEqual(sorted(runs), ["321", "322"])
        self.assertEqual(len(runs["321"]), 2)
        self.assertEqual(fl.queries[0]["query"], TR.build_query(None))
        md = TR.table(runs)
        self.assertIn("Z.B1.ready", md)
        self.assertNotIn("SECRET-TOKEN-VALUE", md)                  # the token never reaches an output

    def test_parse_loki_skips_foreign_lines(self):
        rows = TR.parse_loki(FakeLoki().get({}, "query_range")["result"])
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["boot_id"], "b1")


if __name__ == "__main__":
    unittest.main()
