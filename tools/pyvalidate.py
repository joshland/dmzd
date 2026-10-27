#!/usr/bin/env python3
"""Validate many configs with the formula's schema.validate in one process (oracle of internal/validate's differential test).

  pyvalidate.py [--formula DIR] FILE...   one JSON line per file: {"file": F, "errors": [...]} or {"file": F, "exception": "<type>"}

DIR defaults to $FORMULA, then ../dmz-formula.
"""
import json
import os
import sys

args = sys.argv[1:]
formula = os.environ.get("FORMULA") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "dmz-formula")
if args[:1] == ["--formula"]:
    formula, args = args[1], args[2:]
sys.path.insert(0, os.path.abspath(formula))
import yaml  # noqa: E402
from dmz import schema  # noqa: E402

for path in args:
    try:
        with open(path) as fh:
            doc = yaml.safe_load(fh)
        out = {"file": path, "errors": schema.validate(doc)}
    except Exception as ex:  # R-VAL-16: inputs on which the formula raises
        out = {"file": path, "exception": type(ex).__name__}
    print(json.dumps(out))
