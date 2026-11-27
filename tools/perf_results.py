#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write docs/ci/perf-results/run-N.md from a fetched performance run (tests/rig/ci_logs.py fetch RUN --out DIR).

    tools/perf_results.py DIR/run-N --title "T0 baseline" --suite "phases: P Q" [--out docs/ci/perf-results/run-N.md]

Reads every `TEST <id> <STATUS> <text>` line of the run's job logs and writes the sections tools/perf_compare.py reads (Tuning, Flows, CPU busy)
and, since the Proxmox campaign (docs/ci/PROXMOX-TUNING.md), Irq, Shape and Per-CPU with the nodeshape lines.
"""
import argparse
import glob
import os
import re
import sys

LINE = re.compile(r" TEST (\S+) (PASS|FAIL|ERROR|SKIP) (.*)$")
FLOW = re.compile(r"(\S+) -> (\S+): (\d+) Mbit/s, [\d.]+ GB, (\d+) retransmits")
CPU = re.compile(r"CPU busy ([\d.]+)%")


def read(run_dir):
    """-> [(id, status, text, job file)] in log order, each id once (the first; a story re-run prints its lines again)."""
    out, seen = [], set()
    for path in sorted(glob.glob(os.path.join(run_dir, "jobs", "*.log"))):
        with open(path, errors="replace") as fh:
            for ln in fh:
                m = LINE.search(ln.rstrip("\n"))
                if m and m.group(1) not in seen:
                    seen.add(m.group(1))
                    out.append((m.group(1), m.group(2), m.group(3), os.path.basename(path)))
    return out


def norm(i):
    """The phase runner prefixes each id with its phase (P.P.flow.x); older logs have P.flow.x. -> the short form."""
    m = re.fullmatch(r"([PQ])\.([PQ]\..*)", i)
    return m.group(2) if m and m.group(1) == m.group(2)[0] else i


def render(run, title, suite, lines):
    lines = [(norm(i), s, t, j) for i, s, t, j in lines]
    fails = [f"{i} {j}" for i, s, _, j in lines if s in ("FAIL", "ERROR")]
    md = [f"# Run {run}: {title}", "",
          f"Suite line: `{suite}` (impl dmzd, commit at master). Failed checks: {', '.join(fails) if fails else 'none'}.", ""]

    def section(name, pat, fmt):
        rows = [fmt(i, t) for i, s, t, _ in lines if re.fullmatch(pat, i)]
        if rows:
            md.extend([f"## {name}", ""] + rows + [""])

    section("Tuning", r"[PQ]\.sysctl\.\S+", lambda i, t: f"- {i}: {t.split(': ', 1)[-1]}")
    section("Irq", r"[PQ]\.irq\.\S+", lambda i, t: f"- {i}: {t.split(': ', 1)[-1]}")
    flows = []
    for i, s, t, _ in lines:
        m = FLOW.search(t)
        if re.fullmatch(r"[PQ]\.flow\.\S+", i) and m:
            flows.append((i[0], f"{m.group(1)}-{m.group(2)}", int(m.group(3)), int(m.group(4))))
    if flows:
        md += ["## Flows (Mbit/s)", "", "| Phase | Flow | Mbit/s | Retransmits |", "|---|---|---|---|"]
        for ph in sorted({f[0] for f in flows}):
            rows = sorted(f for f in flows if f[0] == ph)
            md += [f"| {ph} | {f[1]} | {f[2]} | {f[3]} |" for f in rows]
            md.append(f"| {ph} | **sum of six flows** | {sum(f[2] for f in rows)} | {sum(f[3] for f in rows)} |")
        md.append("")
    cpu = []
    for i, s, t, _ in lines:
        m = CPU.search(t)
        if re.fullmatch(r"[PQ]\.cpu\.\S+", i) and m:
            cpu.append((i[0], i.split(".", 2)[2], float(m.group(1))))
    if cpu:
        md += ["## CPU busy (%)", "", "| Phase | Node | Busy |", "|---|---|---|"] + [f"| {p} | {n} | {b:.1f} |" for p, n, b in sorted(cpu)] + [""]
    section("Shape", r"[PQ]\.shape\.\S+", lambda i, t: f"- {i}: `{t.split(': ', 1)[-1]}`")
    section("Per-CPU (busy/softirq/steal %/NET_RX per s)", r"[PQ]\.percpu\.\S+", lambda i, t: f"- {i}: `{t.split(': ', 1)[-1]}`")
    return "\n".join(md).rstrip() + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--title", required=True)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    run = re.sub(r"\D", "", os.path.basename(a.run_dir.rstrip("/"))) or "?"
    text = render(run, a.title, a.suite, read(a.run_dir))
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
