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


class RepairBase(unittest.TestCase):
    """run 179: leftover 10-dmz-* networkd files on an unconfigured node are removed and the rig's base rewritten before the snapshot."""

    def dut(self):
        import suitelib as L
        t = mock.Mock()
        return L, L.DUT("hostb", t), t

    def test_leftover_files_trigger_netconf(self):
        L, d, t = self.dut()
        with mock.patch.object(L.glob, "glob", return_value=["/etc/systemd/network/10-dmz-lan.network"]), \
                mock.patch.object(L.os.path, "exists", return_value=False), mock.patch.object(L.os, "remove") as rm, \
                mock.patch.object(L, "sh", return_value=(0, "ok")) as sh:
            d.repair_base()
        rm.assert_called_once()
        self.assertIn("netconf.py", sh.call_args[0][0][1])
        self.assertIn("--in-job", sh.call_args[0][0])       # run 813: no runner restart from inside the job
        self.assertEqual(t.rec.call_args[0][:2], ("dut.base-repaired", "PASS"))

    def test_a_configured_node_or_a_clean_one_is_left_alone(self):
        L, d, t = self.dut()
        with mock.patch.object(L.glob, "glob", return_value=[]), mock.patch.object(L, "sh") as sh:
            d.repair_base()
        sh.assert_not_called()
        with mock.patch.object(L.glob, "glob", return_value=["/x-dmz-y"]), mock.patch.object(L.os.path, "exists", return_value=True), \
                mock.patch.object(L, "sh") as sh:
            d.repair_base()
        sh.assert_not_called()


class ExpectedFailures(unittest.TestCase):
    def test_the_reboot_job_of_stage_4_may_fail_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as d:
            idx = os.path.join(d, "r7", "run-7")
            os.makedirs(idx)
            with open(os.path.join(idx, "INDEX.md"), "w") as fh:
                fh.write("| 74 | e-reboot | failure | hostb | 60 | `x` |\n| 75 | e-verify | success | hostb | 9 | `y` |\n")
            self.assertEqual(campaign.failed_jobs(7, d), {"e-reboot"})
            self.assertLessEqual(campaign.failed_jobs(7, d), campaign.EXPECTED_FAILED_JOBS["4"])
            with open(os.path.join(idx, "INDEX.md"), "a") as fh:
                fh.write("| 77 | e-finish | failure | hostb | 9 | `z` |\n")
            self.assertFalse(campaign.failed_jobs(7, d) <= campaign.EXPECTED_FAILED_JOBS["4"])

class RepairBaseProfiles(RepairBase):
    def test_other_profiles_are_left_alone(self):
        L, d, t = self.dut()
        with mock.patch.dict(L.os.environ, {"DMZ_RIG_PROFILE": "xrig"}), mock.patch.object(L.glob, "glob", return_value=["/x-dmz-y"]), \
                mock.patch.object(L, "sh") as sh:
            d.repair_base()
        sh.assert_not_called()
