# SPDX-License-Identifier: GPL-2.0-only
"""tests/keepalived6/bed.sh (Q-HA-50 C, step 2): keepalived with VRRPv3 over IPv6 link-local on the live LAN interface moves an IPv4 VIP between two
nodes that have no IPv4 address of their own. Skips where keepalived, tcpdump or user namespaces are missing (the script exits 77)."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))


class Keepalived6Bed(unittest.TestCase):
    def test_bed(self):
        if not shutil.which("unshare"):
            self.skipTest("unshare is not installed")
        p = subprocess.run(["unshare", "-Urnm", os.path.join(ROOT, "tests", "keepalived6", "bed.sh")], capture_output=True, text=True, timeout=300)
        if p.returncode == 77 or "unshare failed" in p.stderr:
            self.skipTest(p.stdout.strip() or p.stderr.strip())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
