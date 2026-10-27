#!/usr/bin/env python3
"""Print the PyYAML safe_load result of each file in a canonical text form (the oracle of internal/config's differential test).

  yamldump.py FILE...     one line per file: `<file>\t<value>` or `<file>\tERROR`

Value forms: n, b:true, i:42, f:1.5 (repr; inf/nan as inf -inf nan), s:"json string", t:<isoformat>, [v,v], {k=v,k=v} in dict order.
"""
import datetime
import json
import sys

import yaml


def dump(v):
    if v is None:
        return "n"
    if isinstance(v, bool):
        return "b:" + ("true" if v else "false")
    if isinstance(v, int):
        return "i:%d" % v
    if isinstance(v, float):
        return "f:" + ("nan" if v != v else "inf" if v == float("inf") else "-inf" if v == float("-inf") else repr(v))
    if isinstance(v, str):
        return "s:" + json.dumps(v, ensure_ascii=True)
    if isinstance(v, (datetime.date, datetime.datetime)):
        return "t"
    if isinstance(v, list):
        return "[" + ",".join(dump(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(dump(k) + "=" + dump(x) for k, x in v.items()) + "}"
    raise TypeError(type(v))


for path in sys.argv[1:]:
    try:
        with open(path) as fh:
            out = dump(yaml.safe_load(fh))
    except Exception:
        out = "ERROR"
    print(path + "\t" + out)
