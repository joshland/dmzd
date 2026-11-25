# SPDX-License-Identifier: GPL-2.0-only
"""The BGP rig fixture generators (tests/rig/bgpfix.py): pure output, and the BIRD file parsed by a real `bird -p` when bird is installed."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import bgpfix as F  # noqa: E402


class Pure(unittest.TestCase):
    def test_core_address(self):
        self.assertEqual(F.core_address("192.168.88.0/24"), "192.168.88.31")
        self.assertEqual(F.core_address("10.20.0.5/24"), "10.20.0.31")

    def test_core_conf_announces_and_peers(self):
        c = F.core_conf("192.168.88.31", [("dut", "192.168.88.1", F.DUT_ASN)])
        for p in F.PERMITTED + (F.REFUSED,):
            self.assertIn(f"route {p} blackhole;", c)
        self.assertNotIn("route 0.0.0.0/0", c)        # the core announces no default of its own
        self.assertIn("export where source = RTS_BGP && net = 0.0.0.0/0;", c)   # it takes the DUT's default into its kernel table (owner 2026-11-25)
        self.assertIn("export none;", F.core_conf("192.168.88.31", [("dut", "192.168.88.1", F.DUT_ASN)], learn_default=False))
        self.assertIn("neighbor 192.168.88.1 as 65001;", c)
        self.assertIn("local as 65100;", c)
        # the core keeps the DUT's routes out of its kernel table (it must keep forwarding to the far hosts itself)
        self.assertIn("import none;", c)
        self.assertNotIn("protocol direct", c)   # a connected network would outrank its static announcement and never be exported

    def test_core_conf_pair_and_default(self):
        c = F.core_conf("192.168.17.31", [("hosta", "192.168.17.2", 65001), ("hostb", "192.168.17.3", 65001)], default_route=True)
        self.assertEqual(c.count("protocol bgp"), 2)
        self.assertIn("route 0.0.0.0/0 blackhole;", c)

    def test_the_core_takes_its_default_from_bgp_only(self):
        self.assertFalse(any(" route add default via 192.168.88.1" in c and "-n bgpcore " in c for c in F.setup_commands("ens19", "192.168.88.0/24", 24, "192.168.88.1")))
        self.assertIn("ip -n bgpcore route add default via 192.168.88.1", F.setup_commands("ens19", "192.168.88.0/24", 24, "192.168.88.1", static_default=True))
        self.assertEqual(F.kernel_default("default via 192.168.17.1 dev bgpcore0 proto bird metric 32\n"), ("192.168.17.1", "bird"))
        self.assertEqual(F.kernel_default("default via 192.168.17.1 dev bgpcore0\n"), ("192.168.17.1", "boot"))
        self.assertEqual(F.kernel_default(""), (None, None))

    def test_setup_and_teardown(self):
        cmds = F.setup_commands("ens19", "192.168.88.0/24", 24, "192.168.88.1")
        self.assertEqual(cmds[0], "ip netns add bgpcore")
        self.assertIn("ip link add bgpcore0 link ens19 type macvlan mode bridge", cmds)
        self.assertIn("ip -n bgpcore addr add 192.168.88.31/24 dev bgpcore0", cmds)
        self.assertIn("ip -n bgpfar1 route add default via 10.200.1.1", cmds)
        self.assertIn("ip -n bgpfar2 addr add 10.200.2.10/24 dev far2-h", cmds)
        self.assertTrue(all(c.startswith("ip ") for c in cmds))
        self.assertEqual(F.teardown_commands(), ["ip netns del bgpfar1", "ip netns del bgpfar2", "ip netns del bgpcore"])

    def test_parent_namespace_and_symmetric_return(self):
        cmds = F.setup_commands("ens19", "192.168.88.0/24", 24, "192.168.88.1", parent_ns="lan")
        self.assertIn("ip -n lan link add bgpcore0 link ens19 type macvlan mode bridge", cmds)
        self.assertIn("ip -n lan link set bgpcore0 netns bgpcore", cmds)
        self.assertEqual(F.client_route_command("192.168.88.50", "192.168.88.1"), "ip -n bgpcore route replace 192.168.88.50/32 via 192.168.88.1 dev bgpcore0")

    def test_scale(self):
        s = F.scale_announce(2000)
        self.assertEqual(len(set(s)), 2000)
        self.assertEqual(s[0], "10.224.0.0/24")
        self.assertEqual(s[256], "10.225.0.0/24")

    def test_parse(self):
        txt = "Name       Proto      Table      State  Since         Info\ndmzbgp_core0 BGP        ---        up     12:00:01.000  Established\ndevice1    Device     ---        up     12:00:00.000  \nx          BGP        ---        start  12:00:00.000  Active"
        self.assertEqual(F.parse_protocols(txt), {"dmzbgp_core0": "Established", "x": "Active"})
        self.assertEqual(F.routes_of("10.200.1.0/24 via 1.1.1.1\n  junk\n10.200.2.0/24 dev x"), {"10.200.1.0/24", "10.200.2.0/24"})


@unittest.skipUnless(shutil.which("bird"), "bird is not installed")
class RealBird(unittest.TestCase):
    def parse(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(text)
        try:
            return subprocess.run(["bird", "-p", "-c", fh.name], capture_output=True, text=True)
        finally:
            os.unlink(fh.name)

    def test_single(self):
        r = self.parse(F.core_conf("192.168.88.31", [("dut", "192.168.88.1", 65001)], default_route=True))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_pair_and_scale(self):
        r = self.parse(F.core_conf("192.168.17.31", [("hosta", "192.168.17.2", 65001), ("hostb", "192.168.17.3", 65001)], announce=F.scale_announce(2000)))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()
