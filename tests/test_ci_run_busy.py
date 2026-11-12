import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "rig"))
import ci_run  # noqa: E402


class Client:
    def __init__(self, tasks):
        self.tasks = tasks

    def api(self, path):
        return {"workflow_runs": self.tasks}


def task(wf, status="running", n=1):
    return {"workflow_id": wf, "status": status, "run_number": n, "name": "j"}


class Busy(unittest.TestCase):
    """docs/TEST-STREAMLINING-NOTES.md item 3: a CI run does not block a rig dispatch; a run on the other rig does not either."""

    def test_ci_never_blocks(self):
        self.assertEqual(ci_run.busy(Client([task("ci.yml")]), "r", "rig-suite.yml"), [])

    def test_same_rig_blocks(self):
        self.assertEqual(len(ci_run.busy(Client([task("rig-suite.yml")]), "r", "rig-suite.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-sa-suite.yml")]), "r", "rig-sa-suite.yml")), 1)

    def test_the_other_rig_does_not(self):
        self.assertEqual(ci_run.busy(Client([task("rig-sa-suite.yml")]), "r", "rig-suite.yml"), [])
        self.assertEqual(ci_run.busy(Client([task("rig-suite.yml")]), "r", "rig-sa-suite.yml"), [])

    def test_a_suite_on_both_rigs_blocks_and_is_blocked_by_either(self):
        self.assertEqual(len(ci_run.busy(Client([task("rig-sa-suite.yml")]), "r", "rig-perf-suite.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-perf-suite.yml")]), "r", "rig-sa-suite.yml")), 1)

    def test_the_single_lane_shares_hostc_with_rig_2(self):
        # the lane's suite uses hostc and cli2's network, which are rig-2's: it never runs beside a rig-1/2 run, in either order
        self.assertEqual(len(ci_run.busy(Client([task("rig-single-suite.yml")]), "r", "rig-single-suite.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-single-suite.yml")]), "r", "rig-suite.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-suite.yml")]), "r", "rig-single-suite.yml")), 1)
        # rig-sa is independent, and the lane's inventory and provisioning touch clic only
        self.assertEqual(ci_run.busy(Client([task("rig-single-suite.yml")]), "r", "rig-sa-suite.yml"), [])
        self.assertEqual(ci_run.busy(Client([task("rig-sa-suite.yml")]), "r", "rig-single-suite.yml"), [])
        for other in ("rig-suite.yml", "rig-sa-suite.yml"):
            self.assertEqual(ci_run.busy(Client([task(other)]), "r", "rig-single-inventory.yml"), [])

    def test_finished_runs_do_not_count(self):
        self.assertEqual(ci_run.busy(Client([task("rig-suite.yml", "success")]), "r", "rig-suite.yml"), [])


if __name__ == "__main__":
    unittest.main()
