# SPDX-License-Identifier: GPL-2.0-only
"""without_limiter: the doctor report minus AL-HA-30, for a VIP pair that cannot rate-reset (Q-HA-29, R-HA-30)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import suitelib as L  # noqa: E402


class WithoutLimiter(unittest.TestCase):
    def doc(self, *findings, exit=2):
        return json.dumps({"exit": exit, "findings": [dict(check=c, level=lv) for c, lv in findings]})

    def test_only_the_limiter_leaves_a_clean_report(self):
        out = json.loads(L.without_limiter(self.doc(("ha.rolerate", "defect"))))
        self.assertEqual(out["exit"], 0)
        self.assertEqual(out["findings"], [])

    def test_a_warning_left_over_is_exit_one(self):
        out = json.loads(L.without_limiter(self.doc(("ha.rolerate", "defect"), ("time.source", "warning"))))
        self.assertEqual(out["exit"], 1)

    def test_another_defect_stays_a_defect(self):
        out = json.loads(L.without_limiter(self.doc(("ha.rolerate", "defect"), ("fw.loaded", "defect"))))
        self.assertEqual(out["exit"], 2)
        self.assertEqual([f["check"] for f in out["findings"]], ["fw.loaded"])

    def test_text_that_is_not_a_report_is_unchanged(self):
        self.assertEqual(L.without_limiter("timeout after 60s"), "timeout after 60s")
        self.assertEqual(L.without_limiter("[1]"), "[1]")


if __name__ == "__main__":
    unittest.main()
