# SPDX-License-Identifier: GPL-2.0-only
"""tools/alloy-add.sh: the node names and labels it knows, rig 1b included (docs/ci/RIG-NETWORK.md "Rig 1b"). `--print` writes the managed block and changes nothing."""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "alloy-add.sh")


def block(host, *extra):
    return subprocess.run(["bash", SCRIPT, "--host", host, "--print", "--no-systemd", *extra], capture_output=True, text=True, timeout=60)


def labels(out):
    got = {}
    for key in ("rig", "topology", "role"):
        for ln in out.splitlines():
            if ln.strip().startswith(key + " ") and "=" in ln:
                got[key] = ln.split("=", 1)[1].strip().strip(",").strip('"')
    return got


class AlloyAdd(unittest.TestCase):
    def test_the_existing_nodes_keep_their_labels(self):
        for host, topo, role in (("hosta", "main", "dut"), ("hostc", "main", "dut"), ("cli1", "main", "client"), ("cliw", "main", "wan"), ("clic", "main", "wan")):
            r = block(host)
            self.assertEqual(r.returncode, 0, f"{host}: {r.stderr}")
            self.assertEqual(labels(r.stdout), {"rig": "dmz", "topology": topo, "role": role}, host)

    def test_rig_1b_nodes_are_known_with_their_own_topology(self):
        for host, role in (("hosta-2", "dut"), ("hostb-2", "dut"), ("cli1-2", "client"), ("cliw-2", "wan")):
            r = block(host)
            self.assertEqual(r.returncode, 0, f"{host}: {r.stderr}")
            self.assertEqual(labels(r.stdout), {"rig": "dmz", "topology": "rig-1b", "role": role}, host)

    def test_the_hostname_of_a_rig_1b_node_maps_to_its_label(self):
        # dmz-testhosta-2.ashbyte.com is hosta-2: the default host label is the hostname without dmz-test or dmz-
        script = open(SCRIPT).read()
        self.assertIn("dmz-test*) h=\"${h#dmz-test}\"", script)
        self.assertEqual("dmz-testhosta-2".removeprefix("dmz-test"), "hosta-2")

    def test_rig_fedora_nodes_by_either_name(self):
        # the machines are called fed-1a ... (their hostnames); the label is rig-fedora-1a; the Loki URL is required (10.77.9.x segment, like sa-*)
        url = ("--loki-url", "http://10.77.1.250:3100/loki/api/v1/push")
        for host, role in (("rig-fed-1a", "dut"), ("fed-1a", "dut"), ("rig-fedora-1b", "dut"), ("fed-cli", "client"), ("rig-fed-cli", "client"), ("fed-isp", "wan")):
            r = block(host, *url)
            self.assertEqual(r.returncode, 0, f"{host}: {r.stderr}")
            self.assertEqual(labels(r.stdout), {"rig": "dmz", "topology": "fedora", "role": role}, host)
        self.assertIn('"rig-fedora-1a"', block("fed-1a", *url).stdout)
        self.assertIn('"fed-1a"', block("rig-fedora-1a", *url).stdout)
        r = block("fed-1a")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--loki-url", r.stderr)

    def test_rig_deb_nodes_by_either_name(self):
        # rig-deb (Debian 13, Q-PKG-9): the host name is the label, deb-a ... the short names; the Loki URL is required (the segment is not recorded)
        url = ("--loki-url", "http://10.77.1.250:3100/loki/api/v1/push")
        for host, role in (("rig-deb-a", "dut"), ("deb-b", "dut"), ("rig-deb-cli", "client"), ("deb-isp", "wan")):
            r = block(host, *url)
            self.assertEqual(r.returncode, 0, f"{host}: {r.stderr}")
            self.assertEqual(labels(r.stdout), {"rig": "dmz", "topology": "debian", "role": role}, host)
        self.assertIn('"rig-deb-a"', block("deb-a", *url).stdout)
        r = block("rig-deb-a")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--loki-url", r.stderr)

    def test_a_stranger_is_still_refused(self):
        r = block("hostz-9")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a rig node", r.stderr)


if __name__ == "__main__":
    unittest.main()
