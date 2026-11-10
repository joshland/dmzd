#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Markdown (and SVG) report of a rig soak (phase S) from fetched job logs. Stdlib only.

    python3 tests/rig/ci_logs.py fetch <run> --out DIR        # the job logs: DIR/run-N/jobs/*.log
    python3 tools/soak_report.py DIR/run-N [DIR/run-M ...] [--out report.md] [--svg charts/]

Inputs are job-log files or directories (searched for *.log). Lines may carry a leading ISO timestamp, which is stripped. Read from the logs:
the sample CSV between `--- samples-csv BEGIN <node>` and `--- samples-csv END <node>` (tests/rig/suite_s.py, columns from tests/rig/stress.py),
the JSON after `--- soak verdict <node>`, the `TEST S.* ...` result lines and the `event <k> <kind> on <node> at <epoch>` lines.
Two or more node blocks (two nodes, or two runs) add a comparison table.
"""
import argparse
import csv
import io
import json
import os
import re
import sys

CLK_TCK = 100                       # clock ticks a second on Linux (utime and stime in /proc/<pid>/stat)
TS = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z?\s?")
BLOCKS = "▁▂▃▄▅▆▇█"
TESTLINE = re.compile(r"^TEST (S\.\S+) (\S+) \[([^\]]*)\]\s?(.*)$")
EVENT = re.compile(r"^event (\S+) (\S+) on (\S+) at (\d+)")


def strip_ts(line):
    return TS.sub("", line.rstrip("\n"), count=1)


def parse_log(text):
    """-> {"blocks": {node: [csv rows]}, "verdicts": {node: dict}, "tests": [(id, result, node, detail)], "events": [(k, kind, node, epoch)]}"""
    out = {"blocks": {}, "verdicts": {}, "tests": [], "events": []}
    lines = [strip_ts(ln) for ln in text.splitlines()]
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = re.match(r"^--- samples-csv BEGIN (\S+)", ln)
        if m:
            node, body = m.group(1), []
            i += 1
            while i < len(lines) and not lines[i].startswith("--- samples-csv END"):
                body.append(lines[i])
                i += 1
            out["blocks"][node] = list(csv.DictReader(io.StringIO("\n".join(body))))
        m = re.match(r"^--- soak verdict (\S+)", ln)
        if m:
            rest = "\n".join(lines[i + 1:])
            try:
                out["verdicts"][m.group(1)], _ = json.JSONDecoder().raw_decode(rest.lstrip())
            except ValueError:
                pass
        m = TESTLINE.match(ln)
        if m:
            out["tests"].append(m.groups())
        m = EVENT.match(ln)
        if m:
            out["events"].append((m.group(1), m.group(2), m.group(3), int(m.group(4))))
        i += 1
    return out


def collect_files(paths):
    """-> [(label, file)]: a file as is, a directory's *.log files (label: the run directory's name)."""
    res = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, fns in sorted(os.walk(p)):
                for fn in sorted(fns):
                    if fn.endswith(".log"):
                        rel = os.path.relpath(root, p).split(os.sep)
                        label = os.path.basename(os.path.abspath(p))
                        if label == "jobs":
                            label = os.path.basename(os.path.dirname(os.path.abspath(p)))
                        res.append((label, os.path.join(root, fn)))
        else:
            res.append((os.path.basename(os.path.dirname(os.path.abspath(p))) if os.path.basename(os.path.dirname(os.path.abspath(p))) != "jobs"
                        else os.path.basename(os.path.dirname(os.path.dirname(os.path.abspath(p)))), p))
    return res


def load(paths):
    """-> [{"label", "node", "rows", "verdict", "tests", "events"}] one per samples-csv block."""
    items = []
    for label, f in collect_files(paths):
        with open(f, errors="replace") as fh:
            d = parse_log(fh.read())
        for node, rows in d["blocks"].items():
            items.append({"label": label, "node": node, "rows": rows, "verdict": d["verdicts"].get(node),
                          "tests": [t for t in d["tests"] if t[2] == node or not t[2]],
                          "events": [e for e in d["events"] if e[2] == node]})
    return items


# ------------------------------------------------------------------ numbers
def num(r, k):
    try:
        return float(r.get(k, ""))
    except (TypeError, ValueError):
        return None


def series(rows, k):
    return [num(r, k) for r in rows]


def clean(xs):
    return [x for x in xs if x is not None]


def daemons(rows):
    names = []
    for k in rows[0]:
        if k.startswith("rss_") and any((num(r, k) or 0) > 0 for r in rows):
            names.append(k[4:])
    return names


def cpu_seconds(ticks):
    """Cumulative ticks summed over deltas; a drop (a restarted process) counts the new value."""
    tot, prev = 0.0, None
    for x in ticks:
        if x is None:
            continue
        if prev is not None:
            tot += x - prev if x >= prev else x
        prev = x
    return tot / CLK_TCK


def cpu_rates(rows, name):
    """-> [(offset s, CPU % of one core over the interval)]"""
    t0 = num(rows[0], "t")
    out, prev = [], None
    for r in rows:
        t, c = num(r, "t"), num(r, f"cpu_{name}")
        if t is None or c is None:
            continue
        if prev is not None and t > prev[0]:
            d = c - prev[1] if c >= prev[1] else c
            out.append((t - t0, 100.0 * d / CLK_TCK / (t - prev[0])))
        prev = (t, c)
    return out


def spark(xs, width=48):
    xs = clean(xs)
    if not xs:
        return ""
    if len(xs) > width:                                       # bucket by max so peaks stay visible
        step = len(xs) / width
        xs = [max(xs[int(i * step):max(int((i + 1) * step), int(i * step) + 1)]) for i in range(width)]
    lo, hi = min(xs), max(xs)
    if hi == lo:
        return BLOCKS[0] * len(xs)
    return "".join(BLOCKS[min(7, int((x - lo) / (hi - lo) * 8))] for x in xs)


def stats(item):
    rows = item["rows"]
    s = {"rows": len(rows), "daemons": {}}
    ts = clean(series(rows, "t"))
    s["duration_s"] = (ts[-1] - ts[0]) if len(ts) > 1 else 0
    for n in daemons(rows):
        rss = clean(series(rows, f"rss_{n}"))
        fd = clean(series(rows, f"fd_{n}"))
        thr = clean(series(rows, f"thr_{n}"))
        cpu = cpu_seconds(series(rows, f"cpu_{n}")) if any(f"cpu_{n}" in r for r in rows[:1]) else None
        s["daemons"][n] = {
            "rss_first": rss[0], "rss_last": rss[-1], "rss_peak": max(rss),
            "growth_pct": 100.0 * (rss[-1] - rss[0]) / rss[0] if rss[0] else 0.0,
            "fd": (fd[0], fd[-1], max(fd)) if fd else None,
            "cpu_s": cpu, "cpu_pct": (100.0 * cpu / s["duration_s"]) if cpu is not None and s["duration_s"] else None,
            "thr_peak": max(thr) if thr else None}
    av = clean(series(rows, "mem_avail_kb"))
    s["mem_avail_min_mb"] = min(av) / 1024 if av else None
    sw = clean(series(rows, "swap_used_kb"))
    s["swap_peak_mb"] = max(sw) / 1024 if sw else None
    ct, cm = clean(series(rows, "ct_count")), clean(series(rows, "ct_max"))
    s["ct_peak"] = max(ct) if ct else None
    s["ct_max"] = max(cm) if cm else None
    s["ct_headroom_pct"] = 100.0 * (1 - s["ct_peak"] / s["ct_max"]) if ct and cm and s["ct_max"] else None
    nft = clean(series(rows, "nft_bytes"))
    s["nft"] = (nft[0], nft[-1], max(nft)) if nft else None
    ld = clean(series(rows, "load1"))
    s["load_peak"] = max(ld) if ld else None
    t0 = ts[0] if ts else 0
    s["ha"] = []
    prev = None
    for r in rows:
        st = r.get("ha_state") or ""
        if st and prev is not None and st != prev:
            s["ha"].append((num(r, "t") - t0, prev, st, num(r, "t")))
        if st:
            prev = st
    return s


# ------------------------------------------------------------------ markdown
def fmt(x, d=1):
    return "-" if x is None else f"{x:.{d}f}"


def mins(s):
    return f"{s / 60:.1f} min"


def stamp(epoch):
    import datetime
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%H:%M:%SZ")


def node_section(item, s):
    L = [f"## {item['label']} / {item['node']}", "",
         f"Duration {mins(s['duration_s'])}, {s['rows']} rows." + (f" Load average (1 min) peak {fmt(s['load_peak'], 2)}." if s["load_peak"] is not None else ""), ""]
    if s["daemons"]:
        L += ["| daemon | RSS first kB | RSS last kB | RSS peak kB | growth % | fd first/last/max | CPU s | CPU % avg | threads peak |", "|---|---|---|---|---|---|---|---|---|"]
        for n, d in s["daemons"].items():
            fd = "/".join(f"{x:.0f}" for x in d["fd"]) if d["fd"] else "-"
            L.append(f"| {n} | {d['rss_first']:.0f} | {d['rss_last']:.0f} | {d['rss_peak']:.0f} | {d['growth_pct']:+.1f} | {fd} | {fmt(d['cpu_s'])} | {fmt(d['cpu_pct'], 2)} | "
                     f"{fmt(d['thr_peak'], 0)} |")
        L.append("")
    L += [f"- Memory available minimum: {fmt(s['mem_avail_min_mb'], 0)} MB; swap peak {fmt(s['swap_peak_mb'], 0)} MB",
          f"- Conntrack peak {fmt(s['ct_peak'], 0)} of max {fmt(s['ct_max'], 0)} (headroom {fmt(s['ct_headroom_pct'])} %)"]
    if s["nft"]:
        L.append(f"- nft ruleset size (bytes): first {s['nft'][0]:.0f}, last {s['nft'][1]:.0f}, max {s['nft'][2]:.0f}")
    if s["ha"]:
        L.append("- HA state changes: " + "; ".join(f"{stamp(e)} (+{mins(o)}) {a} to {b}" for o, a, b, e in s["ha"]))
    else:
        L.append("- HA state changes: none")
    if item["events"]:
        L.append("- Failover events: " + "; ".join(f"#{k} {kind} at {stamp(ep)}" for k, kind, _, ep in item["events"]))
    L.append("")
    rows = item["rows"]
    L.append("RSS over time (per daemon, scaled to its own range) and conntrack:")
    L.append("")
    L.append("```")
    for n in s["daemons"]:
        L.append(f"{n:<14} {spark(series(rows, 'rss_' + n))}")
    L.append(f"{'conntrack':<14} {spark(series(rows, 'ct_count'))}")
    L.append("```")
    L.append("")
    if item["tests"]:
        L += ["| test | result | detail |", "|---|---|---|"]
        for tid, res, _, detail in item["tests"]:
            L.append(f"| {tid} | {res} | {detail[:160].replace('|', '/')} |")
        L.append("")
    if item["verdict"] and item["verdict"].get("problems"):
        L += ["Verdict problems: " + "; ".join(item["verdict"]["problems"]), ""]
    return L


def comparison(items, stl):
    L = ["## Comparison", "", "| run / node | minutes | RSS dmzd last kB | dmzd growth % | dmzd CPU % | mem avail min MB | swap peak MB | conntrack peak | HA changes |",
         "|---|---|---|---|---|---|---|---|---|"]
    for it, s in zip(items, stl):
        d = s["daemons"].get("dmzd", {})
        L.append(f"| {it['label']} / {it['node']} | {s['duration_s'] / 60:.1f} | {fmt(d.get('rss_last'), 0)} | {fmt(d.get('growth_pct'))} | {fmt(d.get('cpu_pct'), 2)} | "
                 f"{fmt(s['mem_avail_min_mb'], 0)} | {fmt(s['swap_peak_mb'], 0)} | {fmt(s['ct_peak'], 0)} | {len(s['ha'])} |")
    L.append("")
    return L


def report(items):
    stl = [stats(i) for i in items if i["rows"]]
    items = [i for i in items if i["rows"]]
    L = ["# Soak report", ""]
    if not items:
        return "\n".join(L + ["No samples-csv blocks found in the input.", ""])
    if len(items) > 1:
        L += comparison(items, stl)
    for it, s in zip(items, stl):
        L += node_section(it, s)
    return "\n".join(L)


# ------------------------------------------------------------------ svg
PALETTE = ["#2a6fdb", "#d9531e", "#2e9e5b", "#8e44ad", "#c9a100", "#17a2b8", "#e83e8c", "#6c757d", "#795548", "#000000"]


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg_chart(title, ylabel, lines):
    """lines: {name: [(x minutes, y)]} -> a standalone SVG document."""
    W, H, L, R, T, B = 760, 360, 70, 150, 34, 40
    pts = [p for v in lines.values() for p in v]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="sans-serif" font-size="11">',
           f'<rect width="{W}" height="{H}" fill="#fff"/>', f'<text x="{L}" y="20" font-size="14" font-weight="bold">{esc(title)}</text>']
    if not pts:
        return "\n".join(out + ['<text x="70" y="100">no data</text>', "</svg>", ""])
    x0, x1 = min(p[0] for p in pts), max(p[0] for p in pts)
    y0, y1 = 0.0, max(p[1] for p in pts) or 1.0
    x1 = x1 if x1 > x0 else x0 + 1

    def sx(x):
        return L + (x - x0) / (x1 - x0) * (W - L - R)

    def sy(y):
        return H - B - (y - y0) / (y1 - y0) * (H - T - B)
    for i in range(5):
        y = y0 + (y1 - y0) * i / 4
        out.append(f'<line x1="{L}" x2="{W - R}" y1="{sy(y):.1f}" y2="{sy(y):.1f}" stroke="#ddd"/>')
        out.append(f'<text x="{L - 6}" y="{sy(y) + 4:.1f}" text-anchor="end">{y:.4g}</text>')
    for i in range(5):
        x = x0 + (x1 - x0) * i / 4
        out.append(f'<text x="{sx(x):.1f}" y="{H - B + 16}" text-anchor="middle">{x:.0f}</text>')
    out.append(f'<text x="{(L + W - R) / 2}" y="{H - 6}" text-anchor="middle">minutes</text>')
    out.append(f'<text x="14" y="{(T + H - B) / 2}" transform="rotate(-90 14 {(T + H - B) / 2})" text-anchor="middle">{esc(ylabel)}</text>')
    for i, (name, v) in enumerate(lines.items()):
        c = PALETTE[i % len(PALETTE)]
        if v:
            out.append(f'<polyline fill="none" stroke="{c}" stroke-width="1.5" points="' + " ".join(f"{sx(x):.1f},{sy(y):.1f}" for x, y in v) + '"/>')
        out.append(f'<rect x="{W - R + 10}" y="{T + 4 + i * 16}" width="10" height="10" fill="{c}"/><text x="{W - R + 26}" y="{T + 13 + i * 16}">{esc(name)}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write_svgs(items, outdir):
    os.makedirs(outdir, exist_ok=True)
    written = []
    for it in items:
        rows = it["rows"]
        if not rows:
            continue
        t0 = num(rows[0], "t")

        def xy(k, scale=1.0):
            return [((num(r, "t") - t0) / 60, num(r, k) / scale) for r in rows if num(r, "t") is not None and num(r, k) is not None]
        names = daemons(rows)
        charts = {
            "rss": ("RSS per daemon", "MB", {n: xy(f"rss_{n}", 1024) for n in names}),
            "cpu": ("CPU per daemon", "% of one core", {n: [(o / 60, v) for o, v in cpu_rates(rows, n)] for n in names if f"cpu_{n}" in rows[0]}),
            "conntrack": ("Conntrack entries", "entries", {"ct_count": xy("ct_count")}),
            "memavail": ("Memory available", "MB", {"mem_avail": xy("mem_avail_kb", 1024)}),
        }
        for key, (title, yl, lines) in charts.items():
            fn = os.path.join(outdir, f"{re.sub(r'[^A-Za-z0-9._-]', '_', it['label'])}_{it['node']}_{key}.svg")
            with open(fn, "w") as fh:
                fh.write(svg_chart(f"{title}: {it['label']} / {it['node']}", yl, lines))
            written.append(fn)
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+", help="job-log files or directories (run-N, run-N/jobs)")
    ap.add_argument("--out", help="write the Markdown here instead of stdout")
    ap.add_argument("--svg", metavar="DIR", help="also write SVG line charts into DIR")
    a = ap.parse_args(argv)
    items = load(a.inputs)
    md = report(items)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    if a.svg:
        for f in write_svgs(items, a.svg):
            print("wrote " + f, file=sys.stderr)
    return 0 if items else 1


if __name__ == "__main__":
    sys.exit(main())
