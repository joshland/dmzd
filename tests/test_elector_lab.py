# SPDX-License-Identifier: GPL-2.0-only
"""tests/elector/lab.py: the scenario table is well formed and `list` works. The lab itself runs under `unshare` with keepalived, arping and irtt and is run by
hand (docs/dev/ELECTOR-LAB.md), not in CI."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
LAB = os.path.join(ROOT, "tests", "elector", "lab.py")
sys.path.insert(0, os.path.join(ROOT, "tests", "elector"))


class Lab(unittest.TestCase):
    def test_scenarios_are_well_formed(self):
        import lab
        self.assertGreaterEqual(len(lab.SCENARIOS), 10)
        for name, sc in lab.SCENARIOS.items():
            self.assertTrue(callable(sc["inject"]), name)
            self.assertTrue(name == name.lower() and " " not in name, name)

    def test_list(self):
        p = subprocess.run([sys.executable, LAB, "list"], capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("cold-start", p.stdout)
        self.assertIn("power-off", p.stdout)


if __name__ == "__main__":
    unittest.main()
