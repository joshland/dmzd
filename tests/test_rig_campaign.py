import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "rig"))
import campaign  # noqa: E402


class Campaign(unittest.TestCase):
    def test_the_stages_that_need_the_owner_told_are_refused_without_the_flag(self):
        with mock.patch.object(campaign, "run_step") as rs:
            self.assertEqual(campaign.main(["run", "--only", "4"]), 3)
            self.assertEqual(campaign.main(["run", "--only", "8"]), 3)
            rs.assert_not_called()

    def test_with_the_flag_the_step_runs(self):
        with mock.patch.object(campaign, "run_step", return_value=True) as rs:
            self.assertEqual(campaign.main(["run", "--only", "4", "--owner-notified", "4"]), 0)
            self.assertEqual(rs.call_count, 1)

    def test_a_failed_step_stops_the_campaign(self):
        seen = []

        def fake(step, out):
            seen.append(step[0])
            return step[0] != "5a"
        with mock.patch.object(campaign, "run_step", side_effect=fake):
            self.assertEqual(campaign.main(["run", "--from", "5a", "--owner-notified", "4,8"]), 1)
        self.assertIn("5a", seen)
        self.assertNotIn("5b", seen)        # the both-rigs steps come after the single-rig lane

    def test_both_rig_steps_never_share_a_lane_with_another_step(self):
        for left, right in campaign.lanes(campaign.STEPS):
            if any(s[3] == "both" for s in left + right):
                self.assertEqual(right, [])

    def test_summary_counts_and_reads_the_fail_lines(self):
        with tempfile.TemporaryDirectory() as d:
            jobs = os.path.join(d, "r9", "run-9", "jobs")
            os.makedirs(jobs)
            with open(os.path.join(jobs, "01-a.log"), "w") as fh:
                fh.write("2026-11-09T07:37:29Z TEST A.x.ok PASS fine\n2026-11-09T07:37:30Z TEST A.x.bad FAIL it broke\n"
                         "2026-11-09T07:37:31Z TEST A.x.sk SKIP no\n2026-11-09T07:37:32Z TEST final.names-footprint PASS peak 12 MiB\n")
            with mock.patch.object(campaign, "sh", return_value=(0, "")):
                text, counts, fails = campaign.summarise(9, d)
        self.assertEqual(counts, {"PASS": 2, "FAIL": 1, "SKIP": 1})
        self.assertIn("A.x.bad", text)
        self.assertIn("peak 12 MiB", text)


if __name__ == "__main__":
    unittest.main()


class Eventually(unittest.TestCase):
    def test_returns_at_the_first_truthy_and_gives_up_at_the_deadline(self):
        import suitelib as L
        calls = []

        def fn():
            calls.append(1)
            return (len(calls) == 3, "x")
        with mock.patch.object(L.time, "sleep"):
            self.assertEqual(L.eventually(fn, within=60), (True, "x"))
            self.assertEqual(len(calls), 3)
            self.assertEqual(L.eventually(lambda: None, within=0), None)
