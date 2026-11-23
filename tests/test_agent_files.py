# SPDX-License-Identifier: GPL-2.0-only
"""CLAUDE.md and AGENTS.md are one set of rules for two tools: they differ only in line 3, which says which copy is which (owner, 2026-11-22)."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AgentFiles(unittest.TestCase):
    def test_claude_and_agents_differ_only_in_line_3(self):
        a = open(os.path.join(ROOT, "CLAUDE.md"), encoding="utf-8").read().split("\n")
        b = open(os.path.join(ROOT, "AGENTS.md"), encoding="utf-8").read().split("\n")
        self.assertEqual(len(a), len(b), "CLAUDE.md and AGENTS.md have different lengths: change both")
        diff = [i + 1 for i, (x, y) in enumerate(zip(a, b)) if x != y]
        self.assertEqual(diff, [3], "CLAUDE.md and AGENTS.md differ in lines %s: change both in the same commit" % diff)


if __name__ == "__main__":
    unittest.main()
