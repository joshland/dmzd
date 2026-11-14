#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Query the rig's private Loki through Grafana, with the token in credentials/grafana-acces.env (never printed).

    python3 tools/loki.py '{rig="dmz",host="hosta"} |~ "dns-names|reconcile"' --since 30m
    python3 tools/loki.py '{rig="dmz",topology="shared-ha"}' --start 2026-11-09T05:36:00Z --end 2026-11-09T05:46:00Z --limit 300
    python3 tools/loki.py --labels            # the label names; --values host  for the values of one

Labels shipped by tools/alloy-add.sh on every rig node: rig="dmz", host (hosta hostb hostc cli1 cli2 cliw sa-a sa-b sa-cli sa-isp), role (dut client wan),
topology (main, shared-ha), unit, level, syslog_identifier, transport. The rig's failed-check evidence uses syslog_identifier="rig-diag" (tests/rig/suitelib.py diag_private);
the boot and fallback timings use syslog_identifier="rig-timing" (tests/rig/timingfmt.py; tools/timing_report.py --loki tabulates them).
The public Forgejo job logs hold only pass/fail lines; the daemons' own journals (names daemon hook events, Kea, keepalived, nft drops) are here.
"""
import argparse
import datetime
import json
import os
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DS = "dac607d7-ab47-4124-b705-8b5028c9fd2d"   # the Loki datasource uid in Grafana (not a secret)


def env():
    out = {}
    with open(os.path.join(ROOT, "credentials", "grafana-acces.env")) as fh:
        for ln in fh:
            if "=" in ln and not ln.lstrip().startswith("#"):
                k, v = ln.strip().split("=", 1)
                out[k] = v
    return out


def get(e, path, **q):
    url = e["GRAFANA_URL"].rstrip("/") + "/api/datasources/proxy/uid/%s/loki/api/v1/%s" % (DS, path)
    if q:
        url += "?" + urllib.parse.urlencode(q)
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + e["TOKEN"]})
    return json.load(urllib.request.urlopen(req, timeout=30))["data"]


def ns(text):
    return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1e9)


def span(a):
    now = time.time()
    if a.start:
        return ns(a.start), ns(a.end) if a.end else int(now * 1e9)
    n, unit = int(a.since[:-1]), a.since[-1]
    secs = n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return int((now - secs) * 1e9), int(now * 1e9)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("query", nargs="?")
    ap.add_argument("--since", default="30m", help="e.g. 30m, 2h, 1d (default 30m)")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--labels", action="store_true")
    ap.add_argument("--values", metavar="LABEL")
    a = ap.parse_args()
    e = env()
    s, t = span(a)
    if a.labels:
        print("\n".join(get(e, "labels", start=s, end=t)))
        return 0
    if a.values:
        print("\n".join(get(e, "label/%s/values" % a.values, start=s, end=t)))
        return 0
    if not a.query:
        ap.error("a query, --labels or --values is needed")
    d = get(e, "query_range", query=a.query, start=s, end=t, limit=a.limit, direction="forward")
    rows = [(int(v[0]), r["stream"].get("host", "?"), v[1]) for r in d["result"] for v in r["values"]]
    for t_, h, line in sorted(rows):
        print(datetime.datetime.fromtimestamp(t_ / 1e9, datetime.timezone.utc).strftime("%H:%M:%S"), h, line[:300])
    return 0


if __name__ == "__main__":
    sys.exit(main())
