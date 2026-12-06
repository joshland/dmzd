#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The spec gate (docs/spec/README.md): keeps the migrated component specs and the communication contracts honest.

    python3 tools/specgate.py [--root DIR]        # exit 1 on an error; also lists what nothing cites

Errors (exit 1):
  * code or a test cites an id (`R-DNSN-4`, `RDNSN4`) of a migrated area that docs/spec does not define;
  * a requirement has no status, or a status outside: built, built gap, planned, not built;
  * a decision record (Q-AREA-n), a Go test (TestName) or a relative link named in docs/spec or docs/contracts does not exist;
  * non-test Go code cites a requirement whose status is `not built` or `planned` (the code is then built, or the status is wrong);
  * a relative markdown link anywhere under docs/ points at a file that does not exist.
An area is migrated when docs/spec/*.md defines at least one id of it; the other areas are still the formula's spec and are not checked here.
Not an error, only listed: a defined requirement no code or test cites (rig-only evidence is fine); a `built` requirement whose evidence
names no test, rig block or golden and which nothing cites (a warning for now, to become an error once the backlog is clear).
"""
import os
import re
import subprocess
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
SKIP_DIRS = ("/.claude/worktrees", "/.git", "/reference", "/node_modules", "/__pycache__", "/docs/")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def implemented_by(defs):
    """Requirements whose paragraph says "Implemented by R-..." and every id it names there is defined: their evidence is those requirements' (the same
    rule as tools/gen-index.py --audit)."""
    out = set()
    for path in spec_files():
        for para in read(path).split("\n\n"):
            m = re.match(r"\*\*(R-[A-Z0-9]+-\d+)\*\*", para)
            via = re.search(r"Implemented by (R-[^.]*)\.", para)
            if m and via:
                ids = re.findall(r"R-[A-Z0-9]+-\d+", via.group(1))
                if ids and all(i in defs for i in ids):
                    out.add(m.group(1))
    return out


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


def definition_meta():
    """{id: the text of the status parenthesis}, to see what evidence a requirement names."""
    meta = {}
    d = os.path.join(ROOT, "docs", "spec")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if f.endswith(".md"):
            text = read(os.path.join(d, f))
            for m in re.finditer(r"(?m)^\*\*(R-[A-Z][A-Z0-9]*-\d+)\*\*\s*\(", text):
                i, depth, j = m.end(), 1, m.end()
                while j < len(text) and depth:
                    depth += {"(": 1, ")": -1}.get(text[j], 0)
                    j += 1
                meta[m.group(1)] = text[i:j - 1]
    return meta


def requirements():
    """[(id, status, meta, text)] for every `**R-X-n** (status; evidence) text` paragraph in docs/spec, in file then source order.
    meta is the parenthesis, text the rest of the paragraph (to the next blank line); tools/gen-index.py builds docs/spec/INDEX.tsv from it."""
    out = []
    d = os.path.join(ROOT, "docs", "spec")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not f.endswith(".md"):
            continue
        text = read(os.path.join(d, f))
        for m in re.finditer(r"(?m)^\*\*(R-[A-Z][A-Z0-9]*-\d+)\*\*\s*\(", text):
            i, depth, j = m.end(), 1, m.end()
            while j < len(text) and depth:
                depth += {"(": 1, ")": -1}.get(text[j], 0)
                j += 1
            k = text.find("\n\n", j)
            k = len(text) if k < 0 else k
            meta = text[i:j - 1]
            out.append((m.group(1), meta.split(";")[0].strip().replace("  ", " "), meta, text[j:k].strip()))
    return out


OLD_DOCS = "docs/old-docs/"
# Who may point into docs/old-docs (owner, 2026-11-22: "isolate old-docs except for deep reference requirements"): the history that cites
# history (decision records and their index, bug reports, development summaries, the remediation triage of the archived review) and the
# files that describe the folder itself. A guide, the spec, a contract, code or a workflow never does.
OLD_DOCS_ALLOWED = ("docs/old-docs/", "docs/decision/", "docs/dev/OPEN-QUESTIONS.md", "bug_reports/", "docs/dev/summaries/",
                    "docs/dev/REMEDIATION_PLAN.md", "docs/dev/AUDIT-2026-11-21.md", "docs/README.md", "CLAUDE.md", "AGENTS.md", ".ignore",
                    "tools/specgate.py", "tests/test_specgate.py")
TEXT_EXT = (".md", ".go", ".py", ".yml", ".yaml", ".sh", ".json", ".html", ".txt", "Makefile", "PKGBUILD", ".spec", ".service")


def repo_files():
    """The tracked files (git ls-files), or every file when ROOT is not a git checkout (the tests' trees)."""
    r = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if r.returncode == 0 and r.stdout.strip():
        return [f for f in r.stdout.split("\n") if f]
    out = []
    for d, dirs, fs in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "__pycache__")]
        out += [os.path.relpath(os.path.join(d, f), ROOT) for f in fs]
    return out


def old_docs_refs():
    """Every file outside OLD_DOCS_ALLOWED that names docs/old-docs (as a path or a relative link)."""
    bad = []
    for rel in sorted(repo_files()):
        rel = rel.replace(os.sep, "/")
        if rel.startswith(OLD_DOCS_ALLOWED) or rel.startswith("reference/") or not rel.endswith(TEXT_EXT):
            continue
        path = os.path.join(ROOT, rel)
        if os.path.isfile(path) and "old-docs/" in read(path):
            bad.append("%s names docs/old-docs: the archive is for history only (decision records, bug reports, summaries); "
                       "link the current document or the decision instead" % rel)
    return bad


def doc_links():
    """Every relative markdown link of every .md file under docs/ that points at a missing file; docs/old-docs is an archive and not kept."""
    bad = []
    for d, dirs, fs in os.walk(os.path.join(ROOT, "docs")):
        if os.path.relpath(d, ROOT).replace(os.sep, "/").startswith(OLD_DOCS.rstrip("/")):
            continue
        for f in sorted(fs):
            if not f.endswith(".md"):
                continue
            path = os.path.join(d, f)
            text = re.sub(r"(?s)```.*?```", "", read(path))   # links in code blocks are examples
            for link in sorted(set(LINK.findall(text))):
                if not os.path.exists(os.path.normpath(os.path.join(d, link))):
                    bad.append("%s: link %s does not exist" % (os.path.relpath(path, ROOT), link))
    return bad


def main():
    defs, errors = definitions()
    areas = {i.split("-")[1] for i in defs}
    cites, go_text, prod_cites = {}, "", {}
    for path in code_files():
        text = read(path)
        if path.endswith(".go"):
            go_text += text
        for m in CITE.finditer(text):
            area, n = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if area in areas:
                cites.setdefault("R-%s-%s" % (area, n), set()).add(os.path.relpath(path, ROOT))
                if path.endswith(".go") and not path.endswith("_test.go"):
                    prod_cites.setdefault("R-%s-%s" % (area, n), set()).add(os.path.relpath(path, ROOT))
    for rid, files in sorted(prod_cites.items()):
        if defs.get(rid) in ("not built", "planned"):
            errors.append("%s is %s but non-test code cites it (%s): the code is built, or the status is wrong" % (rid, defs[rid], ", ".join(sorted(files)[:3])))
    errors += doc_links()
    errors += old_docs_refs()
    for rid, files in sorted(cites.items()):
        if rid not in defs:
            errors.append("%s is cited (%s) but not defined in docs/spec" % (rid, ", ".join(sorted(files)[:3])))
    gofuncs = set(re.findall(r"(?m)^func (Test[A-Za-z0-9_]*)\(", go_text))
    for path in spec_files():
        text, name = read(path), os.path.relpath(path, ROOT)
        for q in sorted(set(DECISION.findall(text))):
            if not any(os.path.exists(os.path.join(ROOT, "docs", "decision", *sub, q + ".md")) for sub in ((), ("superseded",))):
                errors.append("%s: decision %s has no record in docs/decision" % (name, q))
        for t in sorted(set(TESTNAME.findall(text))):
            if t not in gofuncs:
                errors.append("%s: test %s does not exist" % (name, t))
        for link in sorted(set(LINK.findall(text))):
            target = os.path.normpath(os.path.join(os.path.dirname(path), link))
            if not os.path.exists(target):
                errors.append("%s: link %s does not exist" % (name, link))
    meta = definition_meta()
    carried = implemented_by(defs)
    noevidence = sorted(i for i in defs if defs[i] in ("built", "built, gap") and i not in cites and i not in carried
                        and not re.search(r"Test[A-Z]|\brig\b|golden", meta.get(i, "")))
    # Evidence that names a file which is not in the repository, and `built` whose own status says it is pending or untested.
    missing, doubtful = [], []
    for path in spec_files():
        for n, line in enumerate(read(path).splitlines(), 1):
            for f in sorted(set(re.findall(r"(?<![A-Za-z0-9_/.])((?:tests|bin|dmz)/[A-Za-z0-9_./-]+\.(?:py|go|sh|yml|json)|bin/dmzctl)\b", line))):
                if not os.path.exists(os.path.join(ROOT, f)):
                    missing.append("%s:%d %s" % (os.path.relpath(path, ROOT), n, f))
    for i in sorted(defs):
        m = meta.get(i, "")
        if defs[i] in ("built", "built, gap") and not re.search(r"Test[A-Z]", m) and re.search(r"rig pending|never run on the rig|\bno test\b|\bpending\b", m):
            doubtful.append(i)
    uncited = sorted(i for i in defs if i not in cites and defs[i] != ROW)
    print("specgate: %d requirements in %d migrated area(s) (%s); %d cited by code or tests" % (len(defs), len(areas), ", ".join(sorted(areas)) or "none", len(cites)))
    if uncited:
        print("not cited by any code or test (fine when a rig block or a golden is the evidence): " + ", ".join(uncited))
    if noevidence:
        print("WARNING built, with no test, rig block or golden named and no citation (an error once the backlog is clear): " + ", ".join(noevidence))
    if missing:
        print("WARNING evidence names a file that is not in the repository (an error once the backlog is clear): " + "; ".join(missing))
    if doubtful:
        print("WARNING built, but its own status says pending or no test (an error once the backlog is clear): " + ", ".join(doubtful))
    for e in errors:
        print("ERROR " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
