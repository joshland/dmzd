# SPDX-License-Identifier: GPL-2.0-only
# Differential driver: python3 -I pyexplain.py FORMULA_DIR < cases.jsonl > results.jsonl
# Input line:  {"yaml": "...", "queries": [{"who": "peer or tunnel", "to": "ip", "proto": "tcp", "port": 0}]}
# Output line: {"valid": bool, "explain": [{...}|{"crash": "..."}], "access": {"<peer> (<tunnel>)": {...}}}
import json
import sys

import yaml

sys.path.insert(0, sys.argv[1])
from dmz import policy as pol, schema  # noqa: E402
from dmz.model import resolve  # noqa: E402


def find(m, name):
    hits = [(t, p) for t in m.tunnels for p in t.peers if p.name == name]
    if not hits:
        return m.tunnel(name), None
    return hits[0]


for line in sys.stdin:
    case = json.loads(line)
    data = yaml.safe_load(case["yaml"])
    if schema.validate(data):
        print(json.dumps({"valid": False}))
        continue
    m = resolve(data)
    out = {"valid": True, "explain": [], "access": {}}
    for q in case["queries"]:
        try:
            t, p = find(m, q["who"])
            d = pol.evaluate(m, t, p, q["to"], q["proto"], q["port"] or None)
            out["explain"].append({"allowed": d.allowed, "dst_class": d.dst_class, "notes": d.notes, "nat": d.nat, "path": d.path})
        except Exception as ex:
            out["explain"].append({"crash": type(ex).__name__})
    for t in m.tunnels:
        for p in t.peers:
            out["access"][f"{p.name} ({t.name})"] = pol.access_summary(m, t, p)
    print(json.dumps(out, sort_keys=True))
