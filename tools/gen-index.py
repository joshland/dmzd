#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated indexes for cheap surveys (docs/dev/INDEXES.md): docs/decision/INDEX.tsv and docs/spec/INDEX.tsv.

    python3 tools/gen-index.py [--root DIR]            # write both files
    python3 tools/gen-index.py --check [--root DIR]    # exit 1 with "run make index" when either is out of date
    python3 tools/gen-index.py --gaps [--root DIR]     # built requirements with neither rig nor bed evidence, by area
    python3 tools/gen-index.py --audit [--root DIR]    # built requirements no production code cites; decisions no requirement cites; decisions with open actions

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

DEC_HEAD = ["id", "area", "status", "date", "title", "decision", "spec_ids", "related", "cited_by", "open_actions", "superseded_by", "issues"]
REQ_HEAD = ["id", "area", "status", "title", "decisions", "tests", "evidence", "code"]
DEC_DIRS = [("docs", "decision"), ("docs", "decision", "superseded")]   # superseded records are archived in the subfolder (docs/decision/README.md)
OPEN_ACTION = re.compile(r"(?m)^\s*- \[ \]")
# Production code: what ships or runs, not tests, docs, goldens or CI definitions (docs/dev/INDEXES.md "code").
CODE_SKIP = ("docs/", "reference/", "tests/", "bug_reports/", ".forgejo/", ".github/", "samples/", ".claude/")
CODE_EXT = (".go", ".sh", ".py", ".js", ".mjs", ".zig", ".service", ".timer", ".socket", ".nft", ".conf", ".install", ".postinst", ".prerm", ".postrm",
            ".spec", ".tmpfiles", ".tf", ".tmpl", "PKGBUILD")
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


def decision_files():
    """[(qid, path)] for every record, the archived superseded ones included."""
    out = []
    for parts in DEC_DIRS:
        d = os.path.join(ROOT, *parts)
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if re.fullmatch(r"Q-[A-Z][A-Z0-9]*-\d+\.md", f):
                out.append((f[:-3], os.path.join(d, f)))
    return out


def cited_by():
    """{decision id: [requirement ids whose definition paragraph names it]}."""
    by = {}
    for rid, status, meta, text in sg.requirements():
        for q in set(sg.DECISION.findall(meta + " " + text)):
            by.setdefault(q, []).append(rid)
    for path in sg.spec_files():                              # the table rows of validation.md (`| **R-VAL-n** | ...`) cite decisions in the row
        for line in sg.read(path).splitlines():
            m = re.match(r"\|\s*\*\*(R-[A-Z][A-Z0-9]*-\d+)\*\*\s*\|", line)
            if m:
                for q in set(sg.DECISION.findall(line)):
                    by.setdefault(q, []).append(m.group(1))
    out = {q: sorted(set(v), key=key) for q, v in by.items()}
    nb = os.path.join(ROOT, "docs", "spec", "not-built.md")         # a decision listed there is tracked as not built
    for q in set(sg.DECISION.findall(sg.read(nb))) if os.path.exists(nb) else ():
        out.setdefault(q, []).append("not-built")
    return out


def decisions():
    rows, out, cites = table_rows(), [], cited_by()
    for qid, path in decision_files():
        full = sg.read(path)
        fm, body = front(full)
        sec, outcome = rows.get(qid, (None, ""))
        status = "superseded" if fm.get("status") == "superseded" else sec or ("open" if fm.get("status") in ("open", "needs-discussion") else fm.get("status", "") or "open")
        m = re.search(r"(?m)^Decision:[ \t]*(.+)$", "\n".join(body.splitlines()[:30]))
        decision = clean(m.group(1), words=25) if m else clean(outcome, words=25)
        related = sorted({"Q-%s-%s" % k.groups() for k in QID.finditer(full)} - {qid}, key=key) + sorted(set(REPORT.findall(full)))
        out.append((key(qid), [qid, qid.split("-")[1], status, fm.get("decided") or fm.get("raised", ""), clean(fm.get("title", ""), chars=110),
                               decision, ",".join(sorted(set(RID.findall(full)), key=key)), ",".join(related),
                               ",".join(cites.get(qid, []) or (["project"] if fm.get("kind") == "project" else [])),
                               str(len(OPEN_ACTION.findall(full))), fm.get("superseded_by", ""),
                               ",".join(re.findall(r"[a-z][a-z0-9-]*#\d+", fm.get("issues", "")))]))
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


def is_code(rel):
    base = rel.rsplit("/", 1)[-1]
    return (not rel.startswith(CODE_SKIP) and not rel.endswith("_test.go") and (rel.endswith(CODE_EXT) or base == "PKGBUILD")
            and "/testdata/" not in rel)


def code_map(areas):
    """{requirement id: sorted production files that cite it}: the code column, the answer to "where is this built"."""
    cm = {}
    for rel in sorted(repo_list()):
        path = os.path.join(ROOT, rel)
        if not is_code(rel) or not os.path.isfile(path):
            continue
        for m in sg.CITE.finditer(sg.read(path)):
            if m.group(1) and m.group(1) in areas:            # only the R-ABC-n form: production code cites the id, not a test name
                cm.setdefault("R-%s-%s" % (m.group(1), m.group(2)), set()).add(rel)
    return {k: sorted(v) for k, v in cm.items()}


ORDER = ["rig", "bed", "golden", "unit"]


def requirements_rows():
    reqs = sg.requirements()
    areas = {r[0].split("-")[1] for r in reqs}
    ev, testfile = evidence_map(areas)
    cm = code_map(areas)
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
                     ",".join([str(len(tests))] + tests[:3]), evidence, ",".join([str(len(cm.get(rid, [])))] + cm.get(rid, []))])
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


def implemented_by():
    """The requirement ids whose paragraph says "Implemented by R-...": the code that carries them cites the other ids."""
    out = set()
    spec = os.path.join(ROOT, "docs", "spec")
    for f in sorted(os.listdir(spec)):
        if not f.endswith(".md"):
            continue
        for para in sg.read(os.path.join(spec, f)).split("\n\n"):
            m = re.match(r"\*\*(R-[A-Z0-9]+-\d+)\*\*", para)
            if m and re.search(r"Implemented by R-", para):
                out.add(m.group(1))
    return out


def audit():
    """The three lists of docs/dev/INDEXES.md "Audit". It changes nothing."""
    reqs, decs = requirements_rows(), decisions()
    nocode = [r for r in reqs if r[2] in ("built", "built, gap") and r[7].split(",")[0] == "0"]
    carried = implemented_by()
    via = [r for r in nocode if r[0] in carried]
    nocode = [r for r in nocode if r[0] not in carried]
    print("built requirements carried by others (their text says \"Implemented by R-...\"): %d  %s" % (len(via), " ".join(r[0] for r in via)))
    print("built requirements that no production code cites: %d (a rendered golden, a doc or a config may still be the thing built)" % len(nocode))
    by = {}
    for r in nocode:
        by.setdefault(r[1], []).append(r[0].split("-", 2)[2])
    for area, ids in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print("  %-8s %3d  %s" % (area, len(ids), " ".join(ids)))
    unc = [d for d in decs if d[2] == "decided" and not d[8]]
    print("decided records that no requirement cites: %d" % len(unc))
    for d in unc:
        print("  %-12s %s" % (d[0], d[4]))
    act = [d for d in decs if d[2] == "decided" and d[9] != "0"]
    print("decided records with open actions: %d (%d actions)" % (len(act), sum(int(d[9]) for d in act)))
    for d in sorted(act, key=lambda d: -int(d[9])):
        print("  %-12s %2s  %s" % (d[0], d[9], d[4]))
    return 0


def main():
    if "--gaps" in sys.argv:
        return gaps()
    if "--audit" in sys.argv:
        return audit()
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
