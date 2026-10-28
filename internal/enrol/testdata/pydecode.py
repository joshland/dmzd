# SPDX-License-Identifier: GPL-2.0-only
# Differential driver: python3 -I pydecode.py FORMULA_DIR < cases.jsonl > results.jsonl
# Each input line: {"kind": "req"|"resp", "blob": "..."}. Each output line: {"ok": {...}} or {"err": "text"} or {"crash": "Type"}.
import json
import sys

sys.path.insert(0, sys.argv[1])
from dmz import vpn_enroll as ve  # noqa: E402

for line in sys.stdin:
    case = json.loads(line)
    try:
        if case["kind"] == "encreq":
            a = case["args"]
            out = {"blob": ve.encode_request(a["name"], a["key"], a.get("tunnel"), a.get("comment"), a["created"])}
        elif case["kind"] == "encresp":
            a = case["args"]
            out = {"blob": ve.encode_response(a["name"], a["key"], a["endpoint"], a["address"], a["tunnel"], a["dns"], a["allowed"], a.get("psk"), a["ka"])}
        else:
            f = ve.decode_request if case["kind"] == "req" else ve.decode_response
            out = {"ok": f(case["blob"])}
    except ValueError as ex:
        out = {"err": str(ex)}
    except Exception as ex:  # the formula crashes on some input; the Go decoder reports an error instead
        out = {"crash": type(ex).__name__}
    print(json.dumps(out, sort_keys=True))
