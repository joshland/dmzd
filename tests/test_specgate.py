# SPDX-License-Identifier: GPL-2.0-only
"""tools/specgate.py: what it accepts and what it refuses (docs/spec/README.md)."""
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "specgate.py")

SPEC = """# X. Test area (R-ABC)

**R-ABC-1** (built; TestThing_RABC1_Works; Q-ABC-1) The thing shall work.

**R-ABC-2** (planned; rig X1) The other thing shall work.
"""


def tree(files):
    d = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return d


def run(files):
    r = subprocess.run([sys.executable, "-I", TOOL, "--root", tree(files)], capture_output=True, text=True)
    return r.returncode, r.stdout


GOOD = {"docs/spec/abc.md": SPEC, "docs/decision/Q-ABC-1.md": "x\n", "x/thing_test.go": "package x\n// R-ABC-1\nfunc TestThing_RABC1_Works(t *testing.T) {}\n"}


class SpecGate(unittest.TestCase):
    def test_a_consistent_tree_passes(self):
        rc, out = run(GOOD)
        self.assertEqual(rc, 0, out)
        self.assertIn("R-ABC-2", out)          # not cited: listed, not an error

    def test_a_cited_id_that_is_not_defined_fails(self):
        files = dict(GOOD, **{"x/other_test.go": "package x\n// R-ABC-9\n"})
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("R-ABC-9 is cited", out)

    def test_the_test_name_form_counts_as_a_citation(self):
        files = dict(GOOD, **{"x/other_test.go": "package x\nfunc TestFoo_RABC7_Bar(t *testing.T) {}\n"})
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("R-ABC-7 is cited", out)

    def test_a_missing_status_fails(self):
        files = dict(GOOD, **{"docs/spec/abc.md": SPEC.replace("(planned;", "(maybe;")})
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("has status 'maybe'", out)

    def test_a_named_test_that_does_not_exist_fails(self):
        files = dict(GOOD, **{"x/thing_test.go": "package x\n// R-ABC-1\n"})
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("test TestThing_RABC1_Works does not exist", out)

    def test_a_decision_without_a_record_fails(self):
        files = {k: v for k, v in GOOD.items() if k != "docs/decision/Q-ABC-1.md"}
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("decision Q-ABC-1 has no record", out)

    def test_a_broken_link_fails(self):
        files = dict(GOOD, **{"docs/contracts/c.md": "see [it](../spec/nowhere.md)\n"})
        rc, out = run(files)
        self.assertEqual(rc, 1)
        self.assertIn("link ../spec/nowhere.md does not exist", out)

    def test_a_guide_that_points_into_old_docs_fails(self):
        # owner, 2026-11-22: docs/old-docs is isolated; only history (decisions, bug reports, summaries) may cite it
        rc, out = run(dict(GOOD, **{"docs/admin/GUIDE.md": "see [x](../old-docs/x.md)\n", "docs/old-docs/x.md": "old\n"}))
        self.assertEqual(rc, 1, out)
        self.assertIn("docs/admin/GUIDE.md names docs/old-docs", out)

    def test_history_may_cite_old_docs_and_old_docs_links_are_not_kept(self):
        rc, out = run(dict(GOOD, **{"docs/decision/Q-ABC-2.md": "see docs/old-docs/x.md\n", "docs/old-docs/x.md": "[gone](nowhere.md)\n"}))
        self.assertEqual(rc, 0, out)

    def test_an_area_that_is_not_migrated_is_not_checked(self):
        files = dict(GOOD, **{"x/other_test.go": "package x\n// R-ZZZ-1 and R-FW-6\n"})
        rc, _ = run(files)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
