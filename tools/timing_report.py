#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Markdown table of the boot and fallback timings (phases R and Z; docs/ci/TESTING.md "Boot and fallback timing"). Stdlib only.

    python3 tests/rig/ci_logs.py fetch <run> --out DIR            # the job logs: DIR/run-N/jobs/*.log
    python3 tools/timing_report.py DIR/run-N [DIR/run-M ...] [--out report.md]
    python3 tools/timing_report.py --loki --run 321 [--since 6h | --start T --end T] [--limit 2000]

Job-log mode reads the `TIMING <phase>.<id> <node> <seconds>` lines (tests/rig/timingfmt.py); a leading ISO timestamp is stripped. With one run the table
has the value, with several runs it has n, min, median and max per (phase.id, node).
`--loki` reads the same numbers from the nodes' journals in Loki, syslog identifier `rig-timing` (key=value lines: phase id node run sha seconds milestone
boot_id), through tools/loki.py (the token in credentials/grafana-acces.env is never printed). It finds the numbers of a boot whose job log was lost, and
the milestones the boot probe wrote on the node itself. Without `--run` it takes every line in the window; the table then groups by run.
"""
import argparse
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tests", "rig"))

import soak_report as sr  # noqa: E402
import timingfmt  # noqa: E402

SELECTOR = '{rig="dmz", syslog_identifier="rig-timing"}'


def parse_log(text):
    """-> [{"phase", "id", "node", "seconds"}] of the TIMING lines of a job log (duplicates of one log are kept: the caller decides)."""
    out = []
    for ln in text.splitlines():
        r = timingfmt.parse_console(sr.strip_ts(ln))
        if r:
            out.append(r)
    return out


def load_logs(paths):
    """-> {run label: [row]} from job-log files or run directories (the label is the run directory's name)."""
    runs = {}
    for label, f in sr.collect_files(paths):
        with open(f, errors="replace") as fh:
            rows = parse_log(fh.read())
        if rows:
            runs.setdefault(label, []).extend(rows)
    return runs


def dedupe(rows):
    """The same measurement seen twice (the job's line and the probe's journal line, or a log fetched twice) counts once."""
    seen, out = set(), []
    for r in rows:
        k = (r["phase"], r["id"], r["node"], round(r["seconds"], 1), r.get("run", ""))
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def build_query(run=None):
    q = SELECTOR
    if run:
        q += f' |= "run={run} "'
    return q


def parse_loki(result):
    """The `result` list of a Loki query_range answer -> [row] (rows of KEYS with seconds as a float); lines that are not rig-timing lines are skipped."""
    rows = []
    for stream in result or []:
        for _, line in stream.get("values", []):
            r = timingfmt.parse_journal(line)
            if r:
                rows.append(r)
    return rows


def fetch_loki(run=None, since="6h", start=None, end=None, limit=2000, loki=None):
    """-> {run: [row]} from Loki. `loki` is tools/loki.py (a fake in the tests)."""
    if loki is None:
        import loki  # noqa: PLC0415
    ns = type("A", (), {"since": since, "start": start, "end": end})()
    s, t = loki.span(ns)
    e = loki.env()
    d = loki.get(e, "query_range", query=build_query(run), start=s, end=t, limit=limit, direction="forward")
    runs = {}
    for r in dedupe(parse_loki(d["result"])):
        runs.setdefault(r.get("run") or "unknown", []).append(r)
    return runs


def group(runs):
    """{(phase.id, node): [seconds per run]} (one value per run: the first line of the run for that key)."""
    g = {}
    for label, rows in runs.items():
        first = {}
        for r in rows:
            first.setdefault((f"{r['phase']}.{r['id']}", r["node"]), r["seconds"])
        for k, v in first.items():
            g.setdefault(k, []).append(v)
    return g


def fmt(x):
    return f"{x:.1f}"


def table(runs):
    """The Markdown table. One run: id, node, seconds. Several runs: id, node, n, min, median, max."""
    g = group(runs)
    if not g:
        return "No TIMING lines found.\n"
    multi = len(runs) > 1
    lines = [f"Runs: {', '.join(sorted(runs))}", ""]
    if multi:
        lines += ["| id | node | n | min s | median s | max s |", "|---|---|---|---|---|---|"]
        for (tid, node), vals in sorted(g.items()):
            lines.append(f"| {tid} | {node} | {len(vals)} | {fmt(min(vals))} | {fmt(statistics.median(vals))} | {fmt(max(vals))} |")
    else:
        lines += ["| id | node | seconds |", "|---|---|---|"]
        for (tid, node), vals in sorted(g.items()):
            lines.append(f"| {tid} | {node} | {fmt(vals[0])} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="*", help="job-log files or directories (run-N, run-N/jobs)")
    ap.add_argument("--out", help="write the Markdown here instead of stdout")
    ap.add_argument("--loki", action="store_true", help="read the rig-timing journal lines from Loki instead of job logs")
    ap.add_argument("--run", help="with --loki: one run number (GITHUB_RUN_NUMBER)")
    ap.add_argument("--since", default="6h", help="with --loki: e.g. 30m, 6h, 1d (default 6h)")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--limit", type=int, default=2000)
    a = ap.parse_args(argv)
    if a.loki:
        runs = fetch_loki(a.run, a.since, a.start, a.end, a.limit)
    elif a.inputs:
        runs = {k: dedupe(v) for k, v in load_logs(a.inputs).items()}
    else:
        ap.error("job-log inputs or --loki are needed")
    md = table(runs)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    return 0 if runs else 1


if __name__ == "__main__":
    sys.exit(main())
