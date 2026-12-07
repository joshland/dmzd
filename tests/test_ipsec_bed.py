# SPDX-License-Identifier: GPL-2.0-only
"""tests/ipsec/bed.sh (R-IPSEC-20, the local tier): two namespaces, a charon in each, a route-based tunnel. Skips where strongSwan, user namespaces or the
xfrm_interface module are missing (the script exits 77)."""
import os
import shutil
import subprocess
import tempfile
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

    def test_bed_with_dmzd_output(self):
        """The same bed with what dmzd renders (R-IPSEC-5, R-IPSEC-6): `dmzd render` writes swanctl.conf and the namespace state, `dmz-vpn` creates the site
        namespace and moves the XFRM interface into it, charon negotiates and a ping crosses. Needs go to build the two binaries."""
        if not shutil.which("unshare") or not shutil.which("go") or not shutil.which("nsenter"):
            self.skipTest("unshare, nsenter or go is not installed")
        with tempfile.TemporaryDirectory() as d:
            for name in ("dmzd", "dmz-vpn"):
                b = subprocess.run(["go", "build", "-o", os.path.join(d, name), "./cmd/" + name], cwd=ROOT, capture_output=True, text=True, timeout=300)
                self.assertEqual(b.returncode, 0, b.stderr)
            env = dict(os.environ, DMZD=os.path.join(d, "dmzd"), DMZ_VPN=os.path.join(d, "dmz-vpn"))
            p = subprocess.run(["unshare", "-Urnm", os.path.join(ROOT, "tests", "ipsec", "bed-dmzd.sh")], capture_output=True, text=True, timeout=180, env=env)
        if p.returncode == 77 or "unshare failed" in p.stderr:
            self.skipTest(p.stdout.strip() or p.stderr.strip())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
