#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two performance results (docs/ci/perf-results/run-N.md) metric by metric, as % change against a baseline.

    tools/perf_compare.py BASELINE.md CANDIDATE.md [--repeat REPEAT.md] [--threshold 5]

Metrics read from a results file: the Flows table (`| P | cli1-cli2 | ... Mbit/s ... | retransmits |`, the last `Run N`/`Mbit/s` column and the last number of
the Retransmits column), the CPU table (`| P | hosta | ... |`, last numeric column) and the `Tuning` section (`family=... key=value`).
The noise threshold is the larger of --threshold (default 5 %) and the spread between the baseline and its repeat (|a-b| / a, per metric).
A change inside the threshold is printed as `noise`. Higher throughput is better; lower retransmits and CPU are better.
"""
import argparse
import re
import sys

NUM = re.compile(r"-?\d+(?:\.\d+)?")


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def last_num(text):
    m = NUM.findall(text.replace("**", ""))
    return float(m[-1]) if m else None


def parse(text):
    """-> (metrics {name: (value, better)}, tuning {key: value}, family)."""
    metrics, tuning, family = {}, {}, ""
    section, header = "", []
    for ln in text.splitlines():
        if ln.startswith("#"):
            section = ln.lstrip("# ").lower()
            header = []
            continue
        for tok in ln.split():
            if tok.startswith("family="):
                family = tok[7:]
            elif "=" in tok and tok.split("=", 1)[0].startswith(("net.", "performance.")):
                k, v = tok.split("=", 1)
                tuning[k] = v.strip("`,;")
        if not ln.startswith("|"):
            continue
        c = cells(ln)
        if set("".join(c)) <= set("-: "):
            continue
        if not header:
            header = [x.lower() for x in c]
            continue
        phase = c[0].strip("*")
        if phase not in ("P", "Q"):
            continue
        if section.startswith("flows"):
            vcol = [i for i, h in enumerate(header) if re.fullmatch(r"run \d+|mbit/s", h)]
            rcol = [i for i, h in enumerate(header) if h.startswith("retransmits")]
            name = f"{phase} {c[1].strip('*')}"
            if vcol and (v := last_num(c[vcol[-1]])) is not None:
                metrics[name + " Mbit/s"] = (v, +1)
            if rcol and (r := last_num(c[rcol[-1]])) is not None:
                metrics[name + " retransmits"] = (r, -1)
        elif section.startswith("cpu"):
            vcol = [i for i, h in enumerate(header) if re.fullmatch(r"run \d+|busy.*", h)]
            if vcol and (v := last_num(c[vcol[-1]])) is not None:
                metrics[f"{phase} cpu {c[1]}"] = (v, -1)
    return metrics, tuning, family


def pct(a, b):
    return 0.0 if a == b else (float("inf") if a == 0 else 100.0 * (b - a) / a)


def compare(base, cand, repeat=None, threshold=5.0):
    """[(metric, base, cand, change %, noise %, verdict)] over the metrics both have."""
    rows = []
    for name in sorted(set(base) & set(cand)):
        (a, better), (b, _) = base[name], cand[name]
        noise = threshold
        if repeat and name in repeat:
            noise = max(noise, abs(pct(a, repeat[name][0])))
        ch = pct(a, b)
        verdict = "noise" if abs(ch) <= noise else ("better" if ch * better > 0 else "worse")
        rows.append((name, a, b, ch, noise, verdict))
    return rows


def render(rows, base_t, cand_t, base_f, cand_f):
    out = [f"baseline family: {base_f or 'base'}   candidate family: {cand_f or 'base'}"]
    for k in sorted(set(base_t) | set(cand_t)):
        if base_t.get(k) != cand_t.get(k):
            out.append(f"  {k}: {base_t.get(k, '?')} -> {cand_t.get(k, '?')}")
    out.append(f"{'metric':<34}{'baseline':>11}{'candidate':>11}{'change':>9}{'noise':>8}  verdict")
    for name, a, b, ch, noise, v in rows:
        out.append(f"{name:<34}{a:>11.1f}{b:>11.1f}{ch:>+8.1f}%{noise:>7.1f}%  {v}")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("baseline")
    ap.add_argument("candidate")
    ap.add_argument("--repeat", help="the baseline's repeat run: its spread against the baseline sets the noise floor")
    ap.add_argument("--threshold", type=float, default=5.0, help="minimum noise threshold in percent (default 5)")
    a = ap.parse_args(argv)
    texts = []
    for p in [a.baseline, a.candidate] + ([a.repeat] if a.repeat else []):
        with open(p) as fh:
            texts.append(parse(fh.read()))
    (bm, bt, bf), (cm, ct, cf) = texts[0], texts[1]
    rows = compare(bm, cm, texts[2][0] if a.repeat else None, a.threshold)
    if not rows:
        print("no common metrics", file=sys.stderr)
        return 2
    print(render(rows, bt, ct, bf, cf))
    return 0


if __name__ == "__main__":
    sys.exit(main())
