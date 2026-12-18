#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Map the archived Actions runs of ONE repository to their log files: writes ARCHIVE/run-index.tsv.

    python3 tools/forgejo-run-index.py --archive ../run_history/dmzd-archive --dumps ../run_history/dmzd-backup [--repo Firewallers/dmzd]

tools/forgejo-purge-runs.py --archive copies the job logs of the runs it deletes, named by task id (actions_log/<owner>/<repo>/<xx>/<task>.log.zst),
and the rows that say which run a task belonged to go with the delete. Its database backups (`forgejo-before-purge-*.dump`, PostgreSQL custom format)
still hold them. This reads action_run, action_run_job, action_task and repository from every dump with `pg_restore -a -t TABLE -f -` (no database
server, nothing written but the index), keeps the runs of the repository, and writes one line per job, sorted by run number:

    run_number  run_id  workflow  event  job  task_id  log_file  in_archive

Later dumps win where a row appears in several. Read a log with `zstdcat ARCHIVE/actions_log/<log_file>`. Reads only; safe to run again after each purge.
"""
import argparse
import csv
import glob
import os
import re
import subprocess
import sys

TABLES = ("repository", "action_run", "action_run_job", "action_task")
HEADER = ["run_number", "run_id", "workflow", "event", "job", "task_id", "log_file", "in_archive"]


def copy_rows(text):
    """The rows of the COPY blocks of a pg_restore data-only SQL text, as dicts by column name."""
    cols = None
    for line in text.splitlines():
        if line.startswith("COPY "):
            m = re.search(r"\((.*)\)\s+FROM stdin", line)
            cols = [c.strip().strip('"') for c in m.group(1).split(",")] if m else None
            continue
        if cols is None:
            continue
        if line == "\\.":
            cols = None
            continue
        yield dict(zip(cols, line.split("\t")))


def read_dump(path, table):
    r = subprocess.run(["pg_restore", "-a", "-t", table, "-f", "-", path], capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"pg_restore {table} {path}: {r.stderr.strip()[:300]}")
    return r.stdout


def build(texts, repo, logroot):
    """texts: per dump, oldest first, {table: SQL text}. -> (rows, summary). Pure: the only file access is the existence check under logroot."""
    owner, name = (x.lower() for x in repo.split("/", 1))
    repos, runs, jobs, tasks = set(), {}, {}, {}
    for t in texts:
        for r in copy_rows(t.get("repository", "")):
            if r.get("lower_name") == name and r.get("owner_name", "").lower() == owner:
                repos.add(r["id"])
        for r in copy_rows(t.get("action_run", "")):
            if r.get("repo_id") in repos:
                runs[r["id"]] = r
        for r in copy_rows(t.get("action_run_job", "")):
            if r.get("run_id") in runs:
                jobs[r["id"]] = r
        for r in copy_rows(t.get("action_task", "")):
            if r.get("job_id") in jobs:
                tasks[r["id"]] = r
    rows = []
    for t in tasks.values():
        j = jobs[t["job_id"]]
        r = runs[j["run_id"]]
        lf = t.get("log_filename", "")
        if lf == "\\N":
            lf = ""
        have = bool(lf) and os.path.isfile(os.path.join(logroot, lf))
        rows.append([int(r["index"]), r["id"], r.get("workflow_id", ""), r.get("event", ""), j.get("name", ""), t["id"], lf, "yes" if have else "no"])
    rows.sort(key=lambda x: (x[0], int(x[5])))
    summary = {"repo_ids": sorted(repos), "runs": len(runs), "jobs": len(rows), "logs": sum(x[7] == "yes" for x in rows),
               "first": min((int(r["index"]) for r in runs.values()), default=0), "last": max((int(r["index"]) for r in runs.values()), default=0)}
    return rows, summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--archive", required=True, help="the --archive directory of forgejo-purge-runs.py")
    ap.add_argument("--dumps", required=True, help="the directory of its forgejo-before-purge-*.dump backups")
    ap.add_argument("--repo", default="Firewallers/dmzd", help="owner/name")
    a = ap.parse_args(argv)
    dumps = sorted(glob.glob(os.path.join(a.dumps, "forgejo-before-purge-*.dump")))   # the name carries the time: sorted is oldest first
    if not dumps:
        sys.exit(f"no forgejo-before-purge-*.dump in {a.dumps}")
    texts = [{t: read_dump(d, t) for t in TABLES} for d in dumps]
    rows, s = build(texts, a.repo, os.path.join(a.archive, "actions_log"))
    if not s["repo_ids"]:
        sys.exit(f"{a.repo} is in none of the dumps")
    out = os.path.join(a.archive, "run-index.tsv")
    with open(out + ".new", "w", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(HEADER)
        w.writerows(rows)
    os.replace(out + ".new", out)
    print(f"{len(dumps)} dumps, {a.repo} (repo id {', '.join(s['repo_ids'])}): runs {s['first']} to {s['last']} ({s['runs']}), "
          f"{s['jobs']} jobs, {s['logs']} logs in the archive -> {out}")


if __name__ == "__main__":
    main()
