# SPDX-License-Identifier: GPL-2.0-only
"""tests/keepalived6/bed.sh (Q-HA-50 C, step 2): keepalived with VRRPv3 over IPv6 link-local on the live LAN interface moves an IPv4 VIP between two
nodes that have no IPv4 address of their own. Skips where keepalived, tcpdump or user namespaces are missing (the script exits 77)."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))


class Keepalived6Bed(unittest.TestCase):
    def run_bed(self, script, prefix=(), env=None):
        if not shutil.which("unshare"):
            self.skipTest("unshare is not installed")
        p = subprocess.run([*prefix, "unshare", "-Urnm", os.path.join(ROOT, "tests", "keepalived6", script)], capture_output=True, text=True, timeout=300,
                           env={**os.environ, **(env or {})})
        if p.returncode == 77 or "unshare failed" in p.stderr:
            self.skipTest(p.stdout.strip() or p.stderr.strip())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_bed(self):
        self.run_bed("bed.sh")

    def test_slices(self):
        """split-ha's shape: a slice per node, a LAN and a WAN instance per slice in one sync group, each on its live interface."""
        self.run_bed("slices.sh")

    def test_journal(self):
        """keepalived with syslog off and its console to a file does not depend on the journal: a stuck journal (journald on a dead disk) moves
        nothing on a steady MASTER, a BACKUP still takes over, a clean stop still releases the VIP. Through syslog it does not (FINDING lines)."""
        self.run_bed("journal.sh", env={"KA_LOG": "-D -G -l"})

    def test_starve(self):
        """keepalived capped, outweighed and frozen on the MASTER (the keepalived baseline of docs/dev/ELECTOR-TORTURE.md layer 4)."""
        if not shutil.which("systemd-run"):
            self.skipTest("systemd-run is not installed")
        # a CI container has systemd-run but no user manager (no D-Bus session): no delegated cgroup, the same skip as starve.sh's exit 77
        probe = subprocess.run(["systemd-run", "--user", "--scope", "-q", "--", "true"], capture_output=True, text=True, timeout=30)
        if probe.returncode != 0:
            self.skipTest("no systemd user manager for a delegated scope: " + probe.stderr.strip())
        self.run_bed("starve.sh", ("systemd-run", "--user", "--scope", "-q", "-p", "Delegate=yes", "--"))


if __name__ == "__main__":
    unittest.main()
