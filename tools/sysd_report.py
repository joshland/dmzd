#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Markdown report of the rig nodes' startups and shutdowns, from Loki (tests/rig/sysdscan.py writes them, syslog identifier `rig-sysd`). Stdlib only.

    python3 tools/sysd_report.py [--since 24h | --start T --end T] [--run N] [--node hostb] [--stack] [--limit 5000] [--out report.md]

One row per (node, kind, unit) with n, median, p95 and max seconds across the boots in the window (kind `start`: starting to started; `stop`: stopping to
stopped, in the shutdown of the boot before), the slowest first; the failed findings with their boot; and the totals per boot (kernel, userspace, startup,
network-online, shutdown). `--stack` keeps only the units of the dmzd stack. The goal it serves (owner, 2026-11-25): start and stop as rapidly as possible
without corrupting anything, without keeping the peers from reacting, and without a timeout in a critical operation.
"""
import argparse
import os
import re
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tests", "rig"))

import sysdscan  # noqa: E402

SELECTOR = '{rig="dmz", syslog_identifier="rig-sysd"}'
PAIR = re.compile(r"(\w+)=(\S*)")


def parse(line):
    """A rig-sysd line (with or without a syslog prefix) -> dict, or None when it is not one."""
    d = dict(PAIR.findall(line or ""))
    return d if "kind" in d and "node" in d and "boot_id" in d else None


def build_query(run=None, node=None):
    q = SELECTOR
    if run:
        q += f' |= "run={run} "'
    if node:
        q += f' |= "node={node} "'
    return q


def rows_of(result):
    """The `result` list of a Loki query_range answer -> [dict], one per distinct line (a line shipped twice counts once)."""
    seen, out = set(), []
    for stream in result or []:
        for _, line in stream.get("values", []):
            r = parse(line)
            key = tuple(sorted(r.items())) if r else None
            if r and key not in seen:
                seen.add(key)
                out.append(r)
    return out


def p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def units_table(rows, stack=False):
    """[(node, kind, unit, n, median, p95, max)] of the start and stop rows, the slowest (max) first."""
    g = {}
    for r in rows:
        if r["kind"] not in ("start", "stop"):
            continue
        if stack and not sysdscan.STACK.match(r.get("unit", "")):
            continue
        try:
            s = float(r.get("seconds", "-1"))
        except ValueError:
            continue
        if s < 0:
            continue
        g.setdefault((r["node"], r["kind"], r.get("unit", "?")), []).append(s)
    out = [(n, k, u, len(v), statistics.median(v), p95(v), max(v)) for (n, k, u), v in g.items()]
    return sorted(out, key=lambda x: -x[6])


def failures(rows):
    return [(r["node"], r.get("phase", "?"), r.get("run", "?"), r["boot_id"][:8], r.get("id", "?"), r.get("text", "").replace("_", " "))
            for r in rows if r["kind"] == "finding" and r.get("result") == "fail"]


def totals(rows):
    return [(r["node"], r.get("phase", "?"), r.get("run", "?"), r["boot_id"][:8], r.get("kernel"), r.get("userspace"), r.get("total"), r.get("online"),
             r.get("pre_networkd", "-"), r.get("online_net", "-"), r.get("shutdown"))
            for r in rows if r["kind"] == "summary"]


def markdown(rows, stack=False, top=40):
    out = ["# Startup and shutdown of the rig nodes", ""]
    t = totals(rows)
    out += ["## Totals per boot (seconds; -1 = not seen)", "", "| node | phase | run | boot | kernel | userspace | startup | network-online | before networkd | online after networkd | shutdown before |",
            "|---|---|---|---|---|---|---|---|---|---|---|"] + [f"| {' | '.join(str(x) for x in r)} |" for r in t] + [""]
    f = failures(rows)
    out += ["## Failed findings", ""] + ([f"- {n} ({ph}, run {run}, boot {b}): **{i}**: {txt}" for n, ph, run, b, i, txt in f] or ["none"]) + [""]
    u = units_table(rows, stack)[:top]
    out += [f"## Slowest units{' of the dmzd stack' if stack else ''} (top {top} by max)", "", "| node | kind | unit | n | median | p95 | max |", "|---|---|---|---|---|---|---|"]
    out += [f"| {n} | {k} | {un} | {c} | {md:.2f} | {p:.2f} | {mx:.2f} |" for n, k, un, c, md, p, mx in u]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--since", default="24h")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--run")
    ap.add_argument("--node")
    ap.add_argument("--stack", action="store_true")
    ap.add_argument("--limit", type=int, default=5000)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    import loki  # noqa: PLC0415
    s, t = loki.span(a)
    d = loki.get(loki.env(), "query_range", query=build_query(a.run, a.node), start=s, end=t, limit=a.limit, direction="forward")
    text = markdown(rows_of(d["result"]), a.stack)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
