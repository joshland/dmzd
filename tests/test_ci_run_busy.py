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


class PathClient:
    """Records the paths asked; the tasks list fails (as it does on a loaded server), the runs list answers."""
    def __init__(self, runs, fail_runs=False):
        self.runs, self.paths, self.fail_runs = runs, [], fail_runs

    def api(self, path):
        self.paths.append(path)
        if "/actions/runs" in path:
            if self.fail_runs:
                raise TimeoutError("runs list")
            return {"workflow_runs": self.runs}
        if "/actions/tasks" in path and not self.fail_runs:
            raise TimeoutError("tasks list took minutes")
        return {"workflow_runs": [dict(r, run_number=r.get("index_in_repo"), name=r.get("title")) for r in self.runs]}


class BusyFastList(unittest.TestCase):
    """The busy check reads the fast runs list (a loaded server timed the tasks list out on every dispatch after a push) and falls back to the tasks list."""

    RUN = {"workflow_id": "rig-suite.yml", "status": "running", "index_in_repo": 7, "title": "rig-suite"}

    def test_uses_the_runs_list_and_still_sees_a_busy_rig(self):
        c = PathClient([self.RUN])
        self.assertEqual(ci_run.busy(c, "r", "rig-suite.yml"), ["run 7 rig-suite (running)"])
        self.assertTrue(all("/actions/runs" in p for p in c.paths))

    def test_falls_back_to_the_tasks_list(self):
        c = PathClient([self.RUN], fail_runs=True)
        self.assertEqual(len(ci_run.busy(c, "r", "rig-suite.yml")), 1)
        self.assertIn("/actions/tasks", c.paths[-1])


class Busy(unittest.TestCase):
    """docs/ci/TEST-STREAMLINING-NOTES.md item 3: a CI run does not block a rig dispatch; a run on the other rig does not either."""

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

    def test_rig_1b_never_runs_beside_rig_1(self):
        # rig 1b's isonet1 reaches rig 1's LAN (runs 889/890 beside perf 884): serialised with every run that uses rig 1, and with itself
        self.assertEqual(len(ci_run.busy(Client([task("rig-perf-suite.yml")]), "r", "rig-1b-takeover.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-1b-migrate.yml")]), "r", "rig-suite.yml")), 1)
        self.assertEqual(len(ci_run.busy(Client([task("rig-1b-migrate.yml")]), "r", "rig-1b-provision.yml")), 1)
        self.assertEqual(ci_run.busy(Client([task("rig-1b-migrate.yml")]), "r", "rig-sa-suite.yml"), [])

    def test_finished_runs_do_not_count(self):
        self.assertEqual(ci_run.busy(Client([task("rig-suite.yml", "success")]), "r", "rig-suite.yml"), [])


if __name__ == "__main__":
    unittest.main()
