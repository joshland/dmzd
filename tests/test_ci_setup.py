# SPDX-License-Identifier: GPL-2.0-only
"""tools/ci-setup.sh: the package lists of the CI and rig machines, and that every name exists in the Arch repositories (when pacman is here)."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "ci-setup.sh")


def listing(role):
    r = subprocess.run(["bash", SCRIPT, "--role", role, "--list"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.split()


class CISetup(unittest.TestCase):
    def test_a_firewall_has_what_dmzd_installs_on_demand(self):
        got = set(listing("rig-dut"))
        for p in ("bird", "chrony", "conntrack-tools", "dhcpcd", "dnsdist", "ethtool", "iproute2", "kea", "keepalived", "knot-resolver", "nftables", "radvd", "wireguard-tools"):
            self.assertIn(p, got)   # the AddPackage list of internal/render
        self.assertTrue({"iperf3", "tcpdump", "python", "python-yaml"} <= got)

    def test_a_client_has_the_load_and_probe_tools(self):
        got = set(listing("rig-client"))
        self.assertTrue({"iperf3", "hping", "nmap", "bind", "tcpdump", "python", "bird", "dhcp-helper"} <= got)

    def test_the_runner_role_is_docker_and_git(self):
        self.assertEqual(sorted(listing("ci-runner")), ["docker", "git"])

    def test_no_name_twice(self):
        for role in ("rig-dut", "rig-client", "ci-runner"):
            names = listing(role)
            self.assertEqual(len(names), len(set(names)), role)

    def test_a_role_is_required(self):
        r = subprocess.run(["bash", SCRIPT, "--list"], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("usage", r.stderr)

    @unittest.skipUnless(shutil.which("pacman"), "no pacman here")
    def test_every_name_exists_in_the_repositories(self):
        for role in ("rig-dut", "rig-client", "ci-runner"):
            r = subprocess.run(["bash", SCRIPT, "--role", role, "--dry-run"], capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f"{role}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
