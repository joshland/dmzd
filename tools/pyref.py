#!/usr/bin/env python3
"""Run the formula's Python on a config, in the golden layout.

  pyref.py [--formula DIR] render CONFIG OUTDIR   write the golden directory (files with / as __, plan.json)
  pyref.py [--formula DIR] validate CONFIG        print the error list as in tests/golden_errors/*.errors

DIR defaults to $FORMULA, then ../dmz-formula. Exit 1 when the config does not validate.
"""
import argparse
import os
import sys


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--formula", default=os.environ.get("FORMULA") or
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "dmz-formula"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render")
    r.add_argument("config")
    r.add_argument("outdir")
    v = sub.add_parser("validate")
    v.add_argument("config")
    a = ap.parse_args()

    sys.path.insert(0, os.path.abspath(a.formula))
    from dmz import schema  # noqa: E402
    import yaml  # noqa: E402

    if a.cmd == "validate":
        from tests.test_golden_errors import errors_text
        text = errors_text(a.config)
        sys.stdout.write(text)
        return 1 if text else 0

    with open(a.config) as fh:
        errs = schema.validate(yaml.safe_load(fh))
    if errs:
        for e in errs:
            print(e, file=sys.stderr)
        return 1
    from tests.test_golden_v1 import snapshot
    snap = snapshot(a.config)
    os.makedirs(a.outdir, exist_ok=True)
    for fn, text in snap.items():
        with open(os.path.join(a.outdir, fn), "w") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
