#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copy one area of the formula's frozen spec into docs/spec/ in dmzd's form (docs/spec/README.md "Migrated areas").

    python3 tools/spec_migrate.py 05-dhcp dhcp "DHCP (Kea)"

What it does mechanically: drops the Python-test evidence (`tests/test_x.py ...`; the Go tests that cite an id are found by specgate), turns links to the other formula spec files into
plain text "(formula spec)", rewrites the origin line. What stays by hand: folding in docs/DEVIATIONS.md, naming Go tests where an id has none, a read-through.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "..", "dmz-formula", "docs", "spec")


def convert(text):
    out = []
    for para in re.split(r"(\n\n)", text):
        m = re.match(r"\*\*(R-[A-Z][A-Z0-9]*-\d+)\*\* \(", para)
        if m:
            i = m.end()
            depth, j = 1, i
            while j < len(para) and depth:
                depth += {"(": 1, ")": -1}.get(para[j], 0)
                j += 1
            meta = para[i:j - 1]
            parts = [p.strip() for p in re.split(r";\s*", meta)]
            keep = [p for p in parts if not re.match(r"(tests/|test_|dmz/|roles/)", p)]
            if not keep:
                keep = ["built"]
            if keep[0] not in ("built", "built, gap", "planned", "not built"):
                # a status the gate does not know ("built, stage 1", "built, not rig-tested"): it becomes `built, gap` and the words stay as the first evidence note
                word = keep[0]
                keep[0] = "not built" if word.startswith("not built") else ("built, gap" if word.startswith("built") else "built")
                keep.insert(1, "formula status: " + word)
            para = para[:i] + "; ".join(keep) + para[j - 1:]
        out.append(para)
    text = "".join(out)
    text = re.sub(r"\[([0-9]{2}-[a-z-]+\.md)\]\(\1(#[^)]*)?\)", r"\1 (formula spec)", text)
    text = re.sub(r"\[([^\]]+)\]\(\.\./[^)]*\)", r"\1", text)
    return text


def main():
    src, name, title = sys.argv[1:4]
    text = open(os.path.join(SRC, src + ".md"), encoding="utf-8").read()
    text = convert(text)
    text = re.sub(r"(?m)^Origin \(non-normative\):.*\n", "", text)
    lines = text.split("\n")
    lines[0] = f"# {title.upper().split(' ')[0]}: {title}"
    note = (f"\nMigrated from the formula's frozen `{src}.md` on 2026-11-09 (docs/spec/README.md). Status and evidence now name dmzd's tests and the rig; the formula's Python tests are not cited. "
            "Differences from the formula are folded in below and listed in [../DEVIATIONS.md](../DEVIATIONS.md).\n")
    text = "\n".join(lines[:1]) + "\n" + note + "\n".join(lines[1:])
    with open(os.path.join(ROOT, "docs", "spec", name + ".md"), "w", encoding="utf-8") as fh:
        fh.write(text)


if __name__ == "__main__":
    main()
