"""tools/forgejo-run-index.py: the run number of every archived job log, from the purge tool's database backups."""
import importlib.util
import os
import tempfile
import unittest

_p = os.path.join(os.path.dirname(__file__), "..", "tools", "forgejo-run-index.py")
_s = importlib.util.spec_from_file_location("forgejo_run_index", _p)
ri = importlib.util.module_from_spec(_s)
_s.loader.exec_module(ri)


def sql(table, cols, rows):
    """A data-only pg_restore text for one table."""
    body = "\n".join("\t".join(r) for r in rows)
    return f"--\n-- Data\n--\n\nCOPY public.{table} ({', '.join(cols)}) FROM stdin;\n{body}\n\\.\n\n"


REPO = sql("repository", ["id", "owner_name", "lower_name"], [["80", "Firewallers", "dmzd"], ["81", "Firewallers", "other"]])


def dump(runs=(), jobs=(), tasks=()):
    return {"repository": REPO,
            "action_run": sql("action_run", ["id", "repo_id", "index", "workflow_id", "event", "status"], runs),
            "action_run_job": sql("action_run_job", ["id", "run_id", "name"], jobs),
            "action_task": sql("action_task", ["id", "job_id", "log_filename"], tasks)}


class RunIndex(unittest.TestCase):
    def test_copy_rows_reads_columns_by_name_and_stops_at_the_end_mark(self):
        rows = list(ri.copy_rows(sql("t", ["a", '"b"'], [["1", "x"], ["2", "y"]]) + "1\tnot a row\n"))
        self.assertEqual(rows, [{"a": "1", "b": "x"}, {"a": "2", "b": "y"}])

    def test_jobs_of_the_repository_with_their_logs_across_dumps(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "Firewallers", "dmzd", "0a"))
            open(os.path.join(d, "Firewallers", "dmzd", "0a", "10.log.zst"), "w").close()
            old = dump(runs=[["1", "80", "5", "ci.yml", "push", "1"], ["2", "81", "5", "x.yml", "push", "1"]],
                       jobs=[["11", "1", "check"], ["12", "2", "other repo"]],
                       tasks=[["10", "11", "Firewallers/dmzd/0a/10.log.zst"], ["20", "12", "Firewallers/other/14/20.log.zst"]])
            new = dump(runs=[["3", "80", "7", "rig-suite.yml", "workflow_dispatch", "1"]],
                       jobs=[["31", "3", "hosta"], ["32", "3", "hostb"]],
                       tasks=[["31", "31", "Firewallers/dmzd/1f/31.log.zst"], ["32", "32", "\\N"]])
            rows, s = ri.build([old, new], "Firewallers/dmzd", d)
        cases = [  # (run number, job, task id, log file, in archive)
            (5, "check", "10", "Firewallers/dmzd/0a/10.log.zst", "yes"),
            (7, "hosta", "31", "Firewallers/dmzd/1f/31.log.zst", "no"),
            (7, "hostb", "32", "", "no"),
        ]
        self.assertEqual([(r[0], r[4], r[5], r[6], r[7]) for r in rows], cases)
        self.assertEqual((s["repo_ids"], s["runs"], s["jobs"], s["logs"], s["first"], s["last"]), (["80"], 2, 3, 1, 5, 7))

    def test_a_later_dump_wins_for_the_same_row(self):
        a = dump(runs=[["1", "80", "5", "ci.yml", "push", "6"]], jobs=[["11", "1", "check"]], tasks=[["10", "11", "f"]])
        b = dump(runs=[["1", "80", "5", "ci.yml", "push", "1"]], jobs=[["11", "1", "check (renamed)"]], tasks=[["10", "11", "f"]])
        rows, _ = ri.build([a, b], "Firewallers/dmzd", "/nonexistent")
        self.assertEqual([r[4] for r in rows], ["check (renamed)"])

    def test_an_unknown_repository_gives_nothing(self):
        rows, s = ri.build([dump(runs=[["1", "80", "5", "ci.yml", "push", "1"]])], "Someone/else", "/nonexistent")
        self.assertEqual((rows, s["repo_ids"]), ([], []))


class PurgeListing(unittest.TestCase):
    def test_the_purge_writes_a_dated_runs_list_and_never_over_an_old_one(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "tools", "forgejo-purge-runs.py")) as fh:
            t = fh.read()
        self.assertIn('time.strftime("runs-%Y%m%d-%H%M%S.tsv")', t)
        self.assertIn('open(listing, "x"', t)
        self.assertNotIn('"runs.tsv"), "w"', t)


if __name__ == "__main__":
    unittest.main()
