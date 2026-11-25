"""tools/sysd_report.py: the Loki report of the rig nodes' startups and shutdowns, fed with the lines tests/rig/sysdscan.py writes."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import sysd_report as R  # noqa: E402
import sysdscan as S  # noqa: E402
import test_rig_sysdscan as T  # noqa: E402


def loki_result(lines):
    return [{"stream": {"syslog_identifier": "rig-sysd"}, "values": [[str(i), "hostb rig-sysd: " + ln] for i, ln in enumerate(lines)]}]


class Report(unittest.TestCase):
    def rows(self):
        up, down = S.startup(S.entries(T.BOOT)), S.shutdown(S.entries(T.SHUT))
        found = S.findings(up, down, "", [])
        a = S.lines("Z", "hostb", up, down, found, run="900", sha="abcdef12", boot="boot-one")
        b = S.lines("Z", "hostb", up, down, found, run="901", sha="abcdef12", boot="boot-two")
        return R.rows_of(loki_result(a + b + a))          # a line shipped twice counts once

    def test_the_tables(self):
        rows = self.rows()
        self.assertIsNone(R.parse("phase=Z id=B1.guard node=hostb seconds=1.0"))   # a rig-timing line is not a rig-sysd line
        u = {(k, un): (n, mx) for _, k, un, n, md, p, mx in R.units_table(rows, stack=True)}
        self.assertEqual(u[("stop", "conntrackd.service")], (2, 90.1))
        self.assertEqual(u[("start", "dmz-ha-guard.service")][0], 2)
        self.assertNotIn(("stop", "docker.service"), u)                             # --stack keeps the dmzd stack only
        self.assertEqual(R.units_table(rows)[0][2], "docker.service")             # the slowest first (90.5 s, any unit without --stack)
        self.assertIn("stop.order", {f[4] for f in R.failures(rows)})
        self.assertEqual(len(R.totals(rows)), 2)
        md = R.markdown(rows, stack=True)
        self.assertIn("| hostb | stop | conntrackd.service | 2 | 90.10 | 90.10 | 90.10 |", md)
        self.assertIn("**stop.timeout**", md)

    def test_query(self):
        self.assertEqual(R.build_query("900", "hostb"), '{rig="dmz", syslog_identifier="rig-sysd"} |= "run=900 " |= "node=hostb "')


if __name__ == "__main__":
    unittest.main()
