# SPDX-License-Identifier: GPL-2.0-only
"""The rig host names (owner, 2026-11-17: the CI hosts were renamed rig1-hosta, rig2-host, rig-sa-a ... and every runner label now equals the host name).
tools/alloy-add.sh ships the new name as Loki's `host` label and the logical name (hosta, cli1, cliw, clic ...) as `node`; both scripts accept the old names and the short labels.
tests/rig/rignames.py is the Python table; the shell tables must equal it."""
import sys
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import rignames  # noqa: E402

ALLOY = os.path.join(ROOT, "tools", "alloy-add.sh")
CISETUP = os.path.join(ROOT, "tools", "ci-setup.sh")

# new host name -> (short label, role, alloy topology, ci-setup role)
NAMES = {
    "rig1-hosta": ("hosta", "dut", "main", "rig-dut"),
    "rig1-hostb": ("hostb", "dut", "main", "rig-dut"),
    "rig2-host": ("hostc", "dut", "main", "rig-dut"),
    "rig1-cli": ("cli1", "client", "main", "rig-client"),
    "rig1-cli2": ("cli3", "client", "main", "rig-client"),
    "rig2-cli": ("cli2", "client", "main", "rig-client"),
    "rig1-isp": ("cliw", "wan", "main", "rig-client"),
    "rig2-isp": ("clic", "wan", "main", "rig-client"),
    "rig-sa-a": ("sa-a", "dut", "shared-ha", "rig-dut"),
    "rig-sa-b": ("sa-b", "dut", "shared-ha", "rig-dut"),
    "rig-sa-cli": ("sa-cli", "client", "shared-ha", "rig-client"),
    "rig-sa-isp": ("sa-isp", "wan", "shared-ha", "rig-client"),
    "rig-sa-isp2": ("sa-isp2", "wan", "shared-ha", "rig-client"),
    "rig1b-hosta": ("hosta-2", "dut", "rig-1b", "rig-dut"),
    "rig1b-hostb": ("hostb-2", "dut", "rig-1b", "rig-dut"),
    "rig1b-cli": ("cli1-2", "client", "rig-1b", "rig-client"),
    "rig1b-isp": ("cliw-2", "wan", "rig-1b", "rig-client"),
    "rig-fedora-1a": ("fed-1a", "dut", "fedora", "rig-dut"),
    "rig-fedora-1b": ("fed-1b", "dut", "fedora", "rig-dut"),
    "rig-fedora-cli": ("fed-cli", "client", "fedora", "rig-client"),
    "rig-fedora-isp": ("fed-isp", "wan", "fedora", "rig-client"),
    "rig-deb-a": ("deb-a", "dut", "debian", "rig-dut"),
    "rig-deb-b": ("deb-b", "dut", "debian", "rig-dut"),
    "rig-deb-cli": ("deb-cli", "client", "debian", "rig-client"),
    "rig-deb-isp": ("deb-isp", "wan", "debian", "rig-client"),
}


def alloy(host, *extra, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run(["bash", ALLOY, "--print", "--no-systemd", *(["--host", host] if host else []), "--loki-url", "http://10.77.1.250:3100", *extra],
                          capture_output=True, text=True, timeout=60, env=e)


def cisetup(*args, env=None):
    e = {k: v for k, v in os.environ.items() if k not in ("DMZD_CI_ROLE", "DMZD_CI_HOSTNAME")}
    e.update(env or {})
    return subprocess.run(["bash", CISETUP, *args], capture_output=True, text=True, timeout=60, env=e)


def label_of(out, key):
    m = re.search(rf'^\s*{key}\s*=\s*"([^"]*)"', out, re.M)
    return m.group(1) if m else None


class RigNames(unittest.TestCase):
    def test_the_python_table_is_the_table_of_this_test(self):
        self.assertEqual({n: (v[0], v[1], v[2]) for n, v in rignames.NODES.items()}, {short: (name, role, topo) for name, (short, role, topo, _) in NAMES.items()})

    def test_alloy_ships_the_new_name_as_host_and_the_logical_name_as_node(self):
        for name, (short, role, topo, _) in NAMES.items():
            r = alloy(name)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), name, name)
            self.assertEqual(label_of(r.stdout, "node"), short, name)
            self.assertEqual(label_of(r.stdout, "role"), role, name)
            self.assertEqual(label_of(r.stdout, "topology"), topo, name)

    def test_alloy_default_host_follows_the_machines_own_name(self):
        for name, (short, role, topo, _) in NAMES.items():
            r = alloy(None, env={"DMZD_CI_HOSTNAME": name + ".ashbyte.com"})
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), name, name)

    def test_the_old_names_and_short_labels_are_mapped_to_the_new_host_name(self):
        for old, new in (("dmz-testhosta", "rig1-hosta"), ("dmz-cli1", "rig1-cli"), ("dmz-sa-a", "rig-sa-a"), ("dmz-testhosta-2", "rig1b-hosta"), ("hostc", "rig2-host"),
                         ("clic", "rig2-isp"), ("cliw", "rig1-isp"), ("sa-isp", "rig-sa-isp")):
            r = alloy(None, env={"DMZD_CI_HOSTNAME": old})
            self.assertEqual(r.returncode, 0, f"{old}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), new, old)
            self.assertEqual(label_of(alloy(old).stdout, "host"), new, old)

    def test_ci_setup_infers_the_role_from_every_new_name(self):
        for name, (_, _, _, role) in NAMES.items():
            r = cisetup("--list", "--host", name)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertIn(f"role {role}", r.stderr, name)
            r2 = cisetup("--list", env={"DMZD_CI_HOSTNAME": name + ".ashbyte.com"})
            self.assertIn(f"role {role}", r2.stderr, name)

    def test_the_two_scripts_carry_the_same_name_table(self):
        def table(path):
            text = open(path).read()
            m = re.search(r"rig_name\(\) \{.*?\n\}\n", text, re.S)
            self.assertIsNotNone(m, path)
            return [ln.strip() for ln in m.group(0).splitlines() if "echo" in ln and ")" in ln]
        self.assertEqual(table(ALLOY), table(CISETUP))
        self.assertGreaterEqual(len(table(ALLOY)), len(NAMES))
        # every row maps a short or old name to the new name of the Python table
        for ln in table(ALLOY):
            m = re.match(r"(\S+)\) echo (\S+) ;;", ln)
            if not m or m.group(1) == "*":
                continue
            for src in m.group(1).split("|"):
                self.assertEqual(rignames.runner_label(src), m.group(2), src)

    def test_python_conversions(self):
        self.assertEqual(rignames.runner_label("hosta"), "rig1-hosta")
        self.assertEqual(rignames.runner_label("rig1-hosta"), "rig1-hosta")
        self.assertEqual(rignames.runner_label("dmz-testhosta"), "rig1-hosta")
        self.assertEqual(rignames.runner_label("git-ci-0"), "git-ci-0")
        self.assertEqual(rignames.logical("rig2-isp"), "clic")
        self.assertEqual(rignames.logical("dmz-cli1"), "cli1")
        self.assertEqual(rignames.logical("hostc"), "hostc")

    def test_a_name_in_neither_scheme_is_refused(self):
        self.assertNotEqual(alloy("rig9-nothing").returncode, 0)
        self.assertNotEqual(cisetup("--list", "--host", "rig9-nothing").returncode, 0)


if __name__ == "__main__":
    unittest.main()
