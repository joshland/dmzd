# SPDX-License-Identifier: GPL-2.0-only
"""tools/ci-setup.sh: the package lists of the CI and rig machines, and that every name exists in the Arch repositories (when pacman is here)."""
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "ci-setup.sh")


def rig_role(r):
    return r


def run(*args, host=None, detected=None, env=None):
    """host: --host NAME. detected: the machine's own name (DMZD_CI_HOSTNAME replaces `hostname` in the script, for the tests)."""
    e = {k: v for k, v in os.environ.items() if k not in ("DMZD_CI_ROLE", "DMZD_CI_HOSTNAME")}
    e.update(env or {})
    if detected:
        e["DMZD_CI_HOSTNAME"] = detected
    a = list(args) + (["--host", host] if host else [])
    return subprocess.run(["bash", SCRIPT, *a], capture_output=True, text=True, timeout=60, env=e)


def listing(role, os_id="arch"):
    r = subprocess.run(["bash", SCRIPT, "--role", role, "--list"], capture_output=True, text=True, timeout=60, env=dict(os.environ, DMZD_CI_OS=os_id))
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

    def test_debian_gets_the_same_roles_in_debian_names(self):
        # rig-deb (Q-PKG-9): apt and Debian 13's names; no Knot Resolver (Debian has 5.7, not 6), and no Arch-only name left over
        dut, cli = set(listing("rig-dut", "debian")), set(listing("rig-client", "debian"))
        self.assertTrue({"python3", "python3-yaml", "conntrack", "conntrackd", "bird2", "dhcpcd-base", "kea-dhcp4-server", "bind9-dnsutils", "dnsdist", "keepalived"} <= dut)
        self.assertTrue({"hping3", "nmap", "bind9-dnsutils", "bird2", "dhcp-helper", "iperf3"} <= cli)
        for arch_only in ("python", "python-yaml", "conntrack-tools", "bird", "dhcpcd", "kea", "knot-resolver", "bind", "hping"):
            self.assertNotIn(arch_only, dut | cli)
        self.assertEqual(set(listing("rig-dut", "ubuntu debian")), dut)

    def test_the_runner_role_has_no_docker_unless_asked(self):
        self.assertEqual(listing("ci-runner"), ["git"])
        r = subprocess.run(["bash", SCRIPT, "--role", "ci-runner", "--docker", "--list"], capture_output=True, text=True, timeout=60)
        self.assertEqual(sorted(r.stdout.split()), ["docker", "git"])

    def test_no_rig_role_ever_has_docker(self):
        for role in ("rig-dut", "rig-client"):
            self.assertNotIn("docker", listing(role))
            r = subprocess.run(["bash", SCRIPT, "--role", role, "--docker", "--list"], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0, role)
            self.assertIn("docker", r.stderr)

    def test_docker_is_refused_on_a_rig_node_by_its_new_name(self):
        for host in ("rig1-hosta", "rig2-host", "rig1-isp", "rig-sa-cli", "rig1b-hostb"):
            r = run("--role", "ci-runner", "--docker", "--list", host=host)
            self.assertNotEqual(r.returncode, 0, host)
            self.assertIn("rig node", r.stderr)

    def test_docker_is_refused_on_a_rig_node_even_with_the_runner_role(self):
        r = run("--role", "ci-runner", "--docker", "--list", host="hosta-2")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rig node", r.stderr)

    def test_no_name_twice(self):
        for role in ("rig-dut", "rig-client", "ci-runner"):
            names = listing(role)
            self.assertEqual(len(names), len(set(names)), role)

    def test_an_unknown_machine_with_no_role_is_refused(self):
        r = run("--list", host="laptop")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot infer a role", r.stderr)

    def test_the_role_is_inferred_from_the_host_name(self):
        for host, role in (("hosta", "rig-dut"), ("hostb-2", "rig-dut"), ("hostc", "rig-dut"), ("sa-a", "rig-dut"), ("sa-b", "rig-dut"),
                           ("cli1", "rig-client"), ("cli2", "rig-client"), ("cliw", "rig-client"), ("clic", "rig-client"), ("sa-cli", "rig-client"),
                           ("sa-isp", "rig-client"), ("cli1-2", "rig-client"), ("cliw-2", "rig-client"), ("git-ci-0", "ci-runner")):
            r = run("--list", host=host)
            self.assertEqual(r.returncode, 0, f"{host}: {r.stderr}")
            self.assertEqual(r.stdout.split(), listing(role), host)

    def test_the_real_host_name_is_cleaned_like_alloy_add_does(self):
        # dmz-testhosta-2.ashbyte.com is hosta-2, dmz-cli1.ashbyte.com is cli1
        for name, role in (("dmz-testhosta-2.ashbyte.com", "rig-dut"), ("dmz-testhostb.ashbyte.com", "rig-dut"), ("dmz-cli1.ashbyte.com", "rig-client"), ("dmz-sa-a", "rig-dut")):
            r = run("--list", detected=name)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(r.stdout.split(), listing(rig_role(role)), name)

    def test_the_overrides_win_in_order(self):
        # --role beats the environment, the environment beats --host, --host beats the machine's own name
        self.assertEqual(run("--list", "--role", "rig-client", host="hosta", env={"DMZD_CI_ROLE": "ci-runner"}).stdout.split(), listing("rig-client"))
        self.assertEqual(run("--list", host="hosta", env={"DMZD_CI_ROLE": "ci-runner"}).stdout.split(), listing("ci-runner"))
        self.assertEqual(run("--list", host="cli1", detected="dmz-testhosta").stdout.split(), listing("rig-client"))
        self.assertEqual(run("--list", detected="dmz-testhosta").stdout.split(), listing("rig-dut"))

    def test_it_says_where_the_role_came_from(self):
        self.assertIn("from the host name hosta-2", run("--dry-run", "--list", host="hosta-2").stderr)
        self.assertIn("from --role", run("--list", "--role", "rig-dut").stderr)
        self.assertIn("from DMZD_CI_ROLE", run("--list", env={"DMZD_CI_ROLE": "rig-dut"}, host="x").stderr)

    def test_a_bad_role_is_refused(self):
        r = run("--list", "--role", "toaster")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("usage", r.stderr)

    @unittest.skipUnless(shutil.which("pacman"), "no pacman here")
    def test_every_name_exists_in_the_repositories(self):
        for role in ("rig-dut", "rig-client", "ci-runner"):
            r = subprocess.run(["bash", SCRIPT, "--role", role, "--dry-run"], capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f"{role}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
