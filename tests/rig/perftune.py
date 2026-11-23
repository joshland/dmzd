#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The tuning campaign's option (docs/ci/PERFORMANCE_TEST.md, 'Tuning campaign'; Q-CFG-4, docs/dev/design/sysctl-schema.md step 7).

tests/rig/SUITE line:  `sysctl: <family>[-hi] [<family>[-hi] ...]`
  family     one of FAMILIES; the plain name is candidate level 1, the `-hi` suffix level 2; several families combine in one run
  `base`     no change (the baseline and its repeat)
The DUTs' gateway.yml (schema v2) then carries `sysctl.tuning` with those values (or `performance.queues` for nic-queues).
Characters are within what the dispatch input allows (letters, digits, space, - : ; , . _ =).
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE_FILE = os.path.join(HERE, "SUITE")

# family -> {"sysctl": {key: (level1, level2)}} or {"queues": (level1, level2)}; the catalogue (internal/sysctl/catalogue.go) holds the ranges
FAMILIES = {
    "base": {"sysctl": {}},
    "backlog": {"sysctl": {
        "net.core.netdev_max_backlog": (16000, 64000),
        "net.core.netdev_budget": (1200, 2400),
        "net.core.netdev_budget_usecs": (16000, 32000)}},
    "conntrack": {"sysctl": {
        "net.netfilter.nf_conntrack_max": (524288, 1048576),
        "net.netfilter.nf_conntrack_tcp_timeout_established": (86400, 43200),
        "net.netfilter.nf_conntrack_udp_timeout": (15, 10),
        "net.netfilter.nf_conntrack_udp_timeout_stream": (60, 30)}},
    "buffers": {"sysctl": {
        "net.core.rmem_max": (4194304, 16777216),
        "net.core.wmem_max": (4194304, 16777216)}},
    # not a sysctl: performance.queues, a sensitivity probe against the default of one queue per vCPU (at most 8)
    "nic-queues": {"queues": (None, 1)},
}
# every candidate key, read back from the DUT in every run (the baseline too)
ALL_KEYS = sorted({k for f in FAMILIES.values() for k in f.get("sysctl", {})})


class OptionError(ValueError):
    pass


def parse(text):
    """The `sysctl:` line of a SUITE text -> [(family, level)] in order ([] when absent or `base`). Raises OptionError on an unknown family."""
    out = []
    for ln in text.splitlines():
        if not ln.lower().startswith("sysctl:"):
            continue
        for tok in ln.split(":", 1)[1].split():
            low = tok.lower()
            level = 2 if low.endswith("-hi") else 1
            name = low[:-3] if level == 2 else low
            if name not in FAMILIES:
                raise OptionError(f"sysctl: unknown family {tok!r} (known: {', '.join(sorted(FAMILIES))})")
            if name != "base":
                out.append((name, level))
    return out


def requested(path=SUITE_FILE):
    try:
        with open(path) as fh:
            return parse(fh.read())
    except OSError:
        return []


def tuning(selection):
    """{key: value} for the sysctl.tuning section; a later family wins a repeated key."""
    out = {}
    for name, level in selection:
        for k, vals in FAMILIES[name].get("sysctl", {}).items():
            out[k] = vals[level - 1]
    return out


def queues(selection, default):
    q = default
    for name, level in selection:
        v = FAMILIES[name].get("queues")
        if v:
            q = v[level - 1] or default
    return q


def apply(cfg, selection, default_queues):
    """Add the selection to a schema v2 config (in place; returns it)."""
    t = tuning(selection)
    if t:
        cfg.setdefault("sysctl", {})["tuning"] = t
    if any("queues" in FAMILIES[n] for n, _ in selection):
        cfg.setdefault("performance", {})["queues"] = queues(selection, default_queues)
    return cfg


def label(selection):
    return " ".join(f"{n}{'-hi' if lv == 2 else ''}" for n, lv in selection) or "base"


def readback_line(label_, values):
    """The result line text: `family=<label> key=value ...` (values: {key: str}); the results file lists it."""
    return f"family={label_} " + " ".join(f"{k}={values.get(k, '?')}" for k in ALL_KEYS)
