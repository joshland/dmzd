#!/usr/bin/env python3
"""Render many configs with the formula in one process (oracle of the renderers' differential tests).

  pyrender.py [--formula DIR] FILE...   one JSON line per file:
      {"file": F, "snapshot": {golden file name: text, ..., "plan.json": text}}   rendered
      {"file": F, "invalid": true}                                                the config does not validate
      {"file": F, "crash": "<exception>"}                                         the formula's renderers raise on a valid config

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
from tests.test_golden_v1 import snapshot  # noqa: E402

for path in args:
    with open(path) as fh:
        cfg = yaml.safe_load(fh)
    if schema.validate(cfg):
        print(json.dumps({"file": path, "invalid": True}))
        continue
    try:
        print(json.dumps({"file": path, "snapshot": snapshot(path)}))
    except Exception as ex:
        print(json.dumps({"file": path, "crash": f"{type(ex).__name__}: {ex}"}))
