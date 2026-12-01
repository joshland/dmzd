# SPDX-License-Identifier: GPL-2.0-only
"""tools/gen-index.py: the generated indexes of docs/decision and docs/spec (docs/dev/INDEXES.md)."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "gen-index.py")

SPEC = """# X. Test area (R-ABC)

**R-ABC-1** (built; TestThing_RABC1_Works; Q-ABC-1) The thing shall work as `specified` in the rig and the bed and more words follow here.

**R-ABC-2** (planned) The other thing.

**R-ABC-10** (built, gap; rig X1) Tenth thing.
"""
OQ = """# Open questions

## Open

| Id | Status | Question | What is needed |
|---|---|---|---|
| 2026-01-02 | [Q-ABC-2](../decision/Q-ABC-2.md) | Why? | Not decided. A or B |

## Decided

| Date | Id | Question | Decision |
|---|---|---|---|
| 2026-01-01 | [Q-ABC-1](../decision/Q-ABC-1.md) | What? | Owner: "yes" and then a table outcome |
"""
REC1 = '---\nid: Q-ABC-1\ntitle: "What?"\nstatus: decided\nraised: 2025-12-30\ndecided: 2026-01-01\n---\n# Q-ABC-1: What?\n\nDecision: Yes, option A.\n\nSee R-ABC-1, Q-ABC-2 and report-12.\n'
REC2 = '---\nid: Q-ABC-2\ntitle: "Why?"\nstatus: needs-discussion\nraised: 2026-01-02\n---\n# Q-ABC-2: Why?\n\nbody\n'
FILES = {
    "docs/spec/abc.md": SPEC, "docs/dev/OPEN-QUESTIONS.md": OQ,
    "docs/decision/Q-ABC-1.md": REC1, "docs/decision/Q-ABC-2.md": REC2, "docs/decision/TEMPLATE.md": "x\n",
    "x/thing_test.go": "package x\n// R-ABC-1\nfunc TestThing_RABC1_Works(t *testing.T) {}\n",
    "tests/rig/suite.py": "# R-ABC-1 R-ABC-10\n", "tests/vm/flow.py": "# R-ABC-10\n",
}


def tree():
    d = tempfile.mkdtemp()
    for rel, text in FILES.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return d


def run(root, *args):
    return subprocess.run([sys.executable, "-I", TOOL, "--root", root] + list(args), capture_output=True, text=True)


def rows(root, rel):
    with open(os.path.join(root, rel)) as fh:
        return [l.split("\t") for l in fh.read().splitlines()]


class GenIndex(unittest.TestCase):
    def test_spec_rows_and_evidence(self):
        d = tree()
        self.assertEqual(run(d).returncode, 0)
        r = {x[0]: x for x in rows(d, "docs/spec/INDEX.tsv")}
        self.assertEqual([x[0] for x in rows(d, "docs/spec/INDEX.tsv")], ["id", "R-ABC-1", "R-ABC-2", "R-ABC-10"])
        self.assertEqual(r["R-ABC-1"][2:], ["built", "The thing shall work as specified in the rig and the bed ...", "Q-ABC-1",
                                           "1,TestThing_RABC1_Works", "rig+unit"])
        self.assertEqual(r["R-ABC-2"][6], "none")
        self.assertEqual(r["R-ABC-10"][2], "built, gap")
        self.assertEqual(r["R-ABC-10"][6], "rig+bed")

    def test_decision_rows(self):
        d = tree()
        run(d)
        r = rows(d, "docs/decision/INDEX.tsv")
        self.assertEqual(len(r), 3)
        self.assertEqual(r[1], ["Q-ABC-1", "ABC", "decided", "2026-01-01", "What?", "Yes, option A.", "R-ABC-1", "Q-ABC-2,report-12"])
        self.assertEqual(r[2][2], "open")             # the table decides, not the record's needs-discussion
        self.assertEqual(r[2][5], "Not decided. A or B")   # no Decision: line: the table row's outcome

    def test_check_detects_staleness(self):
        d = tree()
        self.assertEqual(run(d, "--check").returncode, 1)
        self.assertIn("run make index", run(d, "--check").stdout)
        run(d)
        self.assertEqual(run(d, "--check").returncode, 0)
        with open(os.path.join(d, "docs/spec/abc.md"), "a") as fh:
            fh.write("\n**R-ABC-11** (planned) New.\n")
        self.assertEqual(run(d, "--check").returncode, 1)

    def test_deterministic(self):
        d = tree()
        run(d)
        with open(os.path.join(d, "docs/spec/INDEX.tsv")) as fh:
            a = fh.read()
        run(d)
        with open(os.path.join(d, "docs/spec/INDEX.tsv")) as fh:
            self.assertEqual(a, fh.read())

    def test_gaps_lists_built_without_rig_or_bed(self):
        d = tree()
        r = run(d, "--gaps")
        self.assertEqual(r.returncode, 0)
        self.assertIn("no rig and no bed evidence: 0", r.stdout)
        os.remove(os.path.join(d, "tests/rig/suite.py"))
        os.remove(os.path.join(d, "tests/vm/flow.py"))
        self.assertIn("ABC", run(d, "--gaps").stdout)
        self.assertIn("evidence: 2", run(d, "--gaps").stdout)


if __name__ == "__main__":
    unittest.main()
