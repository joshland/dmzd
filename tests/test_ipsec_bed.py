# SPDX-License-Identifier: GPL-2.0-only
"""tests/ipsec/bed.sh (R-IPSEC-20, the local tier): two namespaces, a charon in each, a route-based tunnel. Skips where strongSwan, user namespaces or the
xfrm_interface module are missing (the script exits 77)."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))


class IpsecBed(unittest.TestCase):
    def test_bed(self):
        if not shutil.which("unshare"):
            self.skipTest("unshare is not installed")
        p = subprocess.run(["unshare", "-Urnm", os.path.join(ROOT, "tests", "ipsec", "bed.sh")], capture_output=True, text=True, timeout=120)
        if p.returncode == 77 or "unshare failed" in p.stderr:  # a CI container may forbid user namespaces
            self.skipTest(p.stdout.strip() or p.stderr.strip())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
