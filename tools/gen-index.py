#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated indexes for cheap surveys (docs/dev/INDEXES.md): docs/decision/INDEX.tsv and docs/spec/INDEX.tsv.

    python3 tools/gen-index.py [--root DIR]            # write both files
    python3 tools/gen-index.py --check [--root DIR]    # exit 1 with "run make index" when either is out of date
    python3 tools/gen-index.py --gaps [--root DIR]     # built requirements with neither rig nor bed evidence, by area

The requirement parser is tools/specgate.py's (requirements()). Output is deterministic: no timestamps, a stable sort.
"""
import importlib.util
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if "--root" in sys.argv:
    ROOT = os.path.abspath(sys.argv[sys.argv.index("--root") + 1])

_spec = importlib.util.spec_from_file_location("specgate", os.path.join(HERE, "specgate.py"))
sg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sg)
sg.ROOT = ROOT

DEC_HEAD = ["id", "area", "status", "date", "title", "decision", "spec_ids", "related"]
REQ_HEAD = ["id", "area", "status", "title", "decisions", "tests", "evidence"]
QID = re.compile(r"\bQ-([A-Z][A-Z0-9]*)-(\d+)\b")
RID = re.compile(r"\bR-[A-Z][A-Z0-9]*-\d+\b")
REPORT = re.compile(r"\breport-\d+\b")
ROWID = re.compile(r"\[(Q-[A-Z][A-Z0-9]*-\d+)\]\([^)]*\)")


def clean(s, words=None, chars=None):
    """One line, no tabs, markdown links reduced to their text, at most `words` words / `chars` characters."""
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", s)
    s = " ".join(s.replace("`", "").replace("**", "").split())
    if words and len(s.split()) > words:
        s = " ".join(s.split()[:words]) + " ..."
    if chars and len(s) > chars:
        s = s[:chars - 4].rstrip() + " ..."
    return s


def key(qid):
    p = qid.split("-")
    return (p[1], int(p[2]))


def front(text):
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    fm = {}
    for line in (m.group(1).splitlines() if m else []):
        k, _, v = line.partition(":")
        fm[k.strip()] = v.strip().strip('"')
    return fm, text[m.end():] if m else text


def table_rows():
    """{id: (section, outcome text)} from the Open and Decided tables of docs/dev/OPEN-QUESTIONS.md (authoritative for the status)."""
    path = os.path.join(ROOT, "docs", "dev", "OPEN-QUESTIONS.md")
    rows, section = {}, None
    if not os.path.exists(path):
        return rows
    for line in sg.read(path).splitlines():
        if line.startswith("## "):
            h = line[3:].strip().lower()
            section = "open" if h.startswith("open") else "decided" if h.startswith("decided") else None
        elif section and line.startswith("|"):
            m = ROWID.search(line)
            if m:
                cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
                rows.setdefault(m.group(1), (section, cells[-1] if len(cells) >= 4 else ""))
    return rows


def decisions():
    d = os.path.join(ROOT, "docs", "decision")
    rows, out = table_rows(), []
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not re.fullmatch(r"Q-[A-Z][A-Z0-9]*-\d+\.md", f):
            continue
        qid = f[:-3]
        fm, body = front(sg.read(os.path.join(d, f)))
        sec, outcome = rows.get(qid, (None, ""))
        status = sec or ("open" if fm.get("status") in ("open", "needs-discussion") else fm.get("status", "") or "open")
        m = re.search(r"(?m)^Decision:[ \t]*(.+)$", "\n".join(body.splitlines()[:30]))
        decision = clean(m.group(1), words=25) if m else clean(outcome, words=25)
        full = sg.read(os.path.join(d, f))
        related = sorted({"Q-%s-%s" % k.groups() for k in QID.finditer(full)} - {qid}, key=key) + sorted(set(REPORT.findall(full)))
        out.append((key(qid), [qid, qid.split("-")[1], status, fm.get("decided") or fm.get("raised", ""), clean(fm.get("title", ""), chars=110),
                               decision, ",".join(sorted(set(RID.findall(full)), key=key)), ",".join(related)]))
    return [r for _, r in sorted(out)]


def repo_list():
    r = subprocess.run(["git", "-C", ROOT, "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        return [f for f in r.stdout.split("\n") if f]
    return sg.repo_files()


def classify(rel):
    if rel.startswith("tests/rig/") or rel.startswith("docs/ci/"):
        return "rig"
    if rel.startswith("tests/vm/"):
        return "bed"
    if rel.startswith("internal/golden/") or rel.startswith("reference/golden"):
        return "golden"
    if rel.endswith("_test.go") or (rel.startswith("tests/") and rel.endswith(".py")):
        return "unit"
    return None


def evidence_map(areas):
    """{requirement id: set of evidence classes} from where each id (or its test-name form RABC7) appears; {test name: classes of its file}."""
    ev, testfile = {}, {}
    for rel in sorted(repo_list()):
        cls = classify(rel)
        path = os.path.join(ROOT, rel)
        if not cls or not os.path.isfile(path) or not rel.endswith((".go", ".py", ".md", ".yml", ".yaml", ".sh", ".json", ".txt", ".nft", ".conf")):
            continue
        text = sg.read(path)
        for m in sg.CITE.finditer(text):
            area, n = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if area in areas:
                ev.setdefault("R-%s-%s" % (area, n), set()).add(cls)
        if rel.endswith("_test.go"):
            for t in re.findall(r"(?m)^func (Test[A-Za-z0-9_]*)\(", text):
                testfile[t] = cls
    return ev, testfile


ORDER = ["rig", "bed", "golden", "unit"]


def requirements_rows():
    reqs = sg.requirements()
    areas = {r[0].split("-")[1] for r in reqs}
    ev, testfile = evidence_map(areas)
    rows = []
    for rid, status, meta, text in reqs:
        para = meta + " " + text
        tests = []
        for t in sg.TESTNAME.findall(para):
            if t not in tests:
                tests.append(t)
        cls = set(ev.get(rid, ())) | {testfile[t] for t in tests if t in testfile}
        evidence = "+".join(c for c in ORDER if c in cls) or "none"
        decs = sorted(set(sg.DECISION.findall(para)), key=key)
        title = clean(text, words=12) or clean(meta.partition(";")[2], words=12)
        rows.append([rid, rid.split("-")[1], status, title, ",".join(decs),
                     ",".join([str(len(tests))] + tests[:3]), evidence])
    return sorted(rows, key=lambda r: key(r[0]))


def render(head, rows):
    return "\n".join("\t".join(r) for r in [head] + rows) + "\n"


def outputs():
    return {os.path.join("docs", "decision", "INDEX.tsv"): render(DEC_HEAD, decisions()),
            os.path.join("docs", "spec", "INDEX.tsv"): render(REQ_HEAD, requirements_rows())}


def gaps():
    by = {}
    for r in requirements_rows():
        if r[2] in ("built", "built, gap") and not ({"rig", "bed"} & set(r[6].split("+"))):
            by.setdefault(r[1], []).append(r[0])
    total = sum(len(v) for v in by.values())
    print("built requirements with no rig and no bed evidence: %d" % total)
    for area, ids in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print("%-8s %3d  %s" % (area, len(ids), " ".join(i.split("-", 2)[2] for i in ids)))
    return 0


def main():
    if "--gaps" in sys.argv:
        return gaps()
    out = outputs()
    if "--check" in sys.argv:
        stale = [p for p, t in out.items() if not os.path.exists(os.path.join(ROOT, p)) or sg.read(os.path.join(ROOT, p)) != t]
        for p in stale:
            print("%s is out of date: run make index" % p)
        return 1 if stale else 0
    for p, t in out.items():
        with open(os.path.join(ROOT, p), "w", encoding="utf-8") as fh:
            fh.write(t)
        print("wrote %s (%d rows)" % (p, t.count("\n") - 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
