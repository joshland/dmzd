# SPDX-License-Identifier: GPL-2.0-only
"""The rig host names (owner, 2026-11-17: the CI hosts were renamed rig1-hosta, rig2-host, rig-sa-a ...). tools/alloy-add.sh and tools/ci-setup.sh map every name, new or old,
to the short label the rest of the rig uses (Loki's host label, the runner label), so dashboards and queries keep working."""
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOY = os.path.join(ROOT, "tools", "alloy-add.sh")
CISETUP = os.path.join(ROOT, "tools", "ci-setup.sh")

# new host name -> (short label, role, alloy topology, ci-setup role)
NAMES = {
    "rig1-hosta": ("hosta", "dut", "main", "rig-dut"),
    "rig1-hostb": ("hostb", "dut", "main", "rig-dut"),
    "rig2-host": ("hostc", "dut", "main", "rig-dut"),
    "rig1-cli": ("cli1", "client", "main", "rig-client"),
    "rig2-cli": ("cli2", "client", "main", "rig-client"),
    "rig1-isp": ("cliw", "wan", "main", "rig-client"),
    "rig2-isp": ("clic", "wan", "main", "rig-client"),
    "rig-sa-a": ("sa-a", "dut", "shared-ha", "rig-dut"),
    "rig-sa-b": ("sa-b", "dut", "shared-ha", "rig-dut"),
    "rig-sa-cli": ("sa-cli", "client", "shared-ha", "rig-client"),
    "rig-sa-isp": ("sa-isp", "wan", "shared-ha", "rig-client"),
    "rig1b-hosta": ("hosta-2", "dut", "rig-1b", "rig-dut"),
    "rig1b-hostb": ("hostb-2", "dut", "rig-1b", "rig-dut"),
    "rig1b-cli": ("cli1-2", "client", "rig-1b", "rig-client"),
    "rig1b-isp": ("cliw-2", "wan", "rig-1b", "rig-client"),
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
    def test_alloy_maps_every_new_name_to_the_old_short_label(self):
        for name, (label, role, topo, _) in NAMES.items():
            r = alloy(name)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), label, name)
            self.assertEqual(label_of(r.stdout, "role"), role, name)
            self.assertEqual(label_of(r.stdout, "topology"), topo, name)

    def test_alloy_default_host_follows_the_machines_own_name(self):
        for name, (label, role, topo, _) in NAMES.items():
            r = alloy(None, env={"DMZD_CI_HOSTNAME": name + ".ashbyte.com"})
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), label, name)

    def test_the_old_names_still_work(self):
        for old, label in (("dmz-testhosta", "hosta"), ("dmz-cli1", "cli1"), ("dmz-sa-a", "sa-a"), ("dmz-testhosta-2", "hosta-2"), ("hostc", "hostc")):
            r = alloy(None, env={"DMZD_CI_HOSTNAME": old})
            self.assertEqual(r.returncode, 0, f"{old}: {r.stderr}")
            self.assertEqual(label_of(r.stdout, "host"), label, old)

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
            m = re.search(r"rig_label\(\) \{.*?\n\}\n", text, re.S)
            self.assertIsNotNone(m, path)
            return [ln.strip() for ln in m.group(0).splitlines() if "echo" in ln and ")" in ln]
        self.assertEqual(table(ALLOY), table(CISETUP))
        self.assertGreaterEqual(len(table(ALLOY)), len(NAMES))

    def test_a_name_in_neither_scheme_is_refused(self):
        self.assertNotEqual(alloy("rig9-nothing").returncode, 0)
        self.assertNotEqual(cisetup("--list", "--host", "rig9-nothing").returncode, 0)


if __name__ == "__main__":
    unittest.main()
