#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The spec gate (docs/spec/README.md): keeps the migrated component specs and the communication contracts honest.

    python3 tools/specgate.py [--root DIR]        # exit 1 on an error; also lists what nothing cites

Errors (exit 1):
  * code or a test cites an id (`R-DNSN-4`, `RDNSN4`) of a migrated area that docs/spec does not define;
  * a requirement has no status, or a status outside: built, built gap, planned, not built;
  * a decision record (Q-AREA-n), a Go test (TestName) or a relative link named in docs/spec or docs/contracts does not exist.
An area is migrated when docs/spec/*.md defines at least one id of it; the other areas are still the formula's spec and are not checked here.
Not an error, only listed: a defined requirement no code or test cites (rig-only evidence is fine).
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if "--root" in sys.argv:
    ROOT = os.path.abspath(sys.argv[sys.argv.index("--root") + 1])

STATUSES = {"built", "built, gap", "planned", "not built"}
DEF = re.compile(r"^\*\*(R-([A-Z][A-Z0-9]*)-(\d+))\*\*\s*\(")
CITE = re.compile(r"\bR-([A-Z][A-Z0-9]*)-(\d+)\b|(?<![A-Za-z0-9])R([A-Z]{2,6})(\d+)(?!\d)")   # the second form is the test-name one: TestX_RABC7_Y
DECISION = re.compile(r"\bQ-[A-Z][A-Z0-9]*-\d+\b")
TESTNAME = re.compile(r"\bTest[A-Z][A-Za-z0-9_]*\b")
LINK = re.compile(r"\]\((?!https?:|#|mailto:)([^)#\s]+)")
SKIP_DIRS = ("/.git", "/reference", "/node_modules", "/__pycache__", "/docs/")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def spec_files():
    out = []
    for sub in ("spec", "contracts"):
        d = os.path.join(ROOT, "docs", sub)
        if os.path.isdir(d):
            out += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".md")]
    return out


def definitions():
    """{id: status} from docs/spec: the paragraph `**R-X-n** (status; evidence ...)`, the parenthesis may run over lines."""
    defs, errors = {}, []
    d = os.path.join(ROOT, "docs", "spec")
    if not os.path.isdir(d):
        return defs, errors
    for f in sorted(os.listdir(d)):
        if not f.endswith(".md"):
            continue
        text = read(os.path.join(d, f))
        for m in re.finditer(r"(?m)^\*\*(R-([A-Z][A-Z0-9]*)-(\d+))\*\*\s*\(", text):
            i, depth, j = m.end(), 1, m.end()
            while j < len(text) and depth:
                depth += {"(": 1, ")": -1}.get(text[j], 0)
                j += 1
            meta = text[i:j - 1]
            status = meta.split(";")[0].strip().replace("  ", " ")
            if status not in STATUSES:
                errors.append("%s: %s has status %r (want one of %s)" % (f, m.group(1), status, ", ".join(sorted(STATUSES))))
            if m.group(1) in defs:
                errors.append("%s: %s is defined twice" % (f, m.group(1)))
            defs[m.group(1)] = status
        # a catalogue row `| **R-VAL-17** | key | message | ... |` defines an error id that code cites; it has no status of its own
        for m in re.finditer(r"(?m)^\|\s*\*\*(R-([A-Z][A-Z0-9]*)-(\d+))\*\*\s*\|", text):
            if m.group(1) in defs:
                errors.append("%s: %s is defined twice" % (f, m.group(1)))
            defs[m.group(1)] = ROW
    return defs, errors


ROW = "error row"


def code_files():
    for d, dirs, fs in os.walk(ROOT):
        rel = d.replace(ROOT, "") + "/"
        if any(s in rel for s in SKIP_DIRS):
            continue
        for f in fs:
            if f.endswith(".go") or (f.endswith(".py") and "/tests/" in rel + "x"):
                yield os.path.join(d, f)


def main():
    defs, errors = definitions()
    areas = {i.split("-")[1] for i in defs}
    cites, go_text = {}, ""
    for path in code_files():
        text = read(path)
        if path.endswith(".go"):
            go_text += text
        for m in CITE.finditer(text):
            area, n = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if area in areas:
                cites.setdefault("R-%s-%s" % (area, n), set()).add(os.path.relpath(path, ROOT))
    for rid, files in sorted(cites.items()):
        if rid not in defs:
            errors.append("%s is cited (%s) but not defined in docs/spec" % (rid, ", ".join(sorted(files)[:3])))
    gofuncs = set(re.findall(r"(?m)^func (Test[A-Za-z0-9_]*)\(", go_text))
    for path in spec_files():
        text, name = read(path), os.path.relpath(path, ROOT)
        for q in sorted(set(DECISION.findall(text))):
            if not os.path.exists(os.path.join(ROOT, "docs", "decision", q + ".md")):
                errors.append("%s: decision %s has no record in docs/decision" % (name, q))
        for t in sorted(set(TESTNAME.findall(text))):
            if t not in gofuncs:
                errors.append("%s: test %s does not exist" % (name, t))
        for link in sorted(set(LINK.findall(text))):
            target = os.path.normpath(os.path.join(os.path.dirname(path), link))
            if not os.path.exists(target):
                errors.append("%s: link %s does not exist" % (name, link))
    uncited = sorted(i for i in defs if i not in cites and defs[i] != ROW)
    print("specgate: %d requirements in %d migrated area(s) (%s); %d cited by code or tests" % (len(defs), len(areas), ", ".join(sorted(areas)) or "none", len(cites)))
    if uncited:
        print("not cited by any code or test (fine when a rig block or a golden is the evidence): " + ", ".join(uncited))
    for e in errors:
        print("ERROR " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
