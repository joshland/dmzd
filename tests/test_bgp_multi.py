# SPDX-License-Identifier: GPL-2.0-only
"""The four-peer BGP fixture (tests/rig/bgpmulti.py) and the HA config with four neighbors (rigcfg.bgp_ha_multi): pure output, the BIRD files parsed by a real `bird -p`
when bird is installed, and the documents by the real validator when dmzctl is on the PATH (R-RTG-5, R-RTG-8; the routing DMZ of the owner's OpnSense plan)."""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import bgpmulti as M  # noqa: E402
import rigcfg  # noqa: E402

MACS = {"ens18": "bc:24:11:00:00:01", "ens19": "bc:24:11:00:00:02", "ens20": "bc:24:11:00:00:03"}


class Peers(unittest.TestCase):
    def test_four_peers_each_with_its_own_address_asn_namespace_and_far_network(self):
        ps = M.peers("192.168.17.0/24")
        self.assertEqual(len(ps), 4)
        self.assertEqual([p["addr"] for p in ps], ["192.168.17.31", "192.168.17.32", "192.168.17.33", "192.168.17.34"])
        self.assertEqual([p["asn"] for p in ps], [65101, 65102, 65103, 65104])
        for key in ("name", "ns", "far_ns", "far_net", "nic"):
            self.assertEqual(len({p[key] for p in ps}), 4, key)
        nets = [ipaddress.ip_network(p["far_net"]) for p in ps]
        for i, a in enumerate(nets):
            for b in nets[i + 1:]:
                self.assertFalse(a.overlaps(b))

    def test_each_peer_announces_its_own_network_and_one_it_must_not(self):
        ps = M.peers("192.168.17.0/24")
        for i, p in enumerate(ps):
            conf = M.peer_conf(p, [("hosta", "192.168.17.2", 65001), ("hostb", "192.168.17.3", 65001)])
            self.assertIn(f"route {p['far_net']} blackhole;", conf)
            self.assertIn(f"route {p['leak']} blackhole;", conf)
            self.assertNotEqual(p["leak"], p["far_net"])
            self.assertIn(p["leak"], [q["far_net"] for q in ps if q is not p], "the leak is another peer's network: the DUT's per-peer filter must refuse it")
            self.assertEqual(conf.count("protocol bgp"), 2)
            self.assertIn(f"local as {p['asn']};", conf)

    def test_setup_and_teardown_cover_every_namespace(self):
        ps = M.peers("192.168.17.0/24")
        cmds = M.setup_commands(ps, "ens19", 24, "192.168.17.1")
        for p in ps:
            self.assertIn(f"ip netns add {p['ns']}", cmds)
            self.assertIn(f"ip link add {p['nic']} link ens19 type macvlan mode bridge", cmds)
            self.assertIn(f"ip -n {p['ns']} addr add {p['addr']}/24 dev {p['nic']}", cmds)
            self.assertIn(f"ip -n {p['far_ns']} route add default via {ipaddress.ip_network(p['far_net']).network_address + 1}", cmds)
        down = M.teardown_commands(ps)
        for p in ps:
            self.assertIn(f"ip netns del {p['ns']}", down)
            self.assertIn(f"ip netns del {p['far_ns']}", down)

    def test_the_far_hosts_are_not_in_the_leak_or_far_networks_of_the_main_bgp_phases(self):
        for p in M.peers("192.168.17.0/24"):
            self.assertFalse(ipaddress.ip_network(p["far_net"]).overlaps(ipaddress.ip_network("10.200.0.0/16")))


class Config(unittest.TestCase):
    def test_four_neighbors_a_filter_each_and_only_its_own_prefix_accepted(self):
        cfg = rigcfg.bgp_ha_multi("hosta", MACS)
        nb = cfg["routing"]["bgp"]["neighbors"]
        self.assertEqual([n["name"] for n in nb], ["peer1", "peer2", "peer3", "peer4"])
        self.assertEqual([n["asn"] for n in nb], [65101, 65102, 65103, 65104])
        self.assertEqual(len({n["import"] for n in nb}), 4)
        flt = {f["name"]: [r["match"] for r in f["rules"]] for f in cfg["routing"]["filters"]}
        ps = M.peers("192.168.17.0/24")
        for n, p in zip(nb, ps):
            self.assertEqual(flt[n["import"]], [p["far_net"]], n["name"])      # its own network only: the leak of another peer is refused
        self.assertTrue(all(n["source"] == cfg["lan"]["name"] for n in nb))

    def test_the_pair_documents_differ_only_in_their_own_parts(self):
        a, b = rigcfg.bgp_ha_multi("hosta", MACS), rigcfg.bgp_ha_multi("hostb", MACS)
        self.assertEqual(a["routing"]["bgp"]["neighbors"], b["routing"]["bgp"]["neighbors"])
        self.assertNotEqual(a["routing"]["router_id"], b["routing"]["router_id"])

    def test_the_peer_configs_and_the_document_are_accepted_by_the_real_tools(self):
        ps = M.peers("192.168.17.0/24")
        bird = shutil.which("bird")
        if bird:
            for p in ps:
                with tempfile.NamedTemporaryFile("w", suffix=".conf") as fh:
                    fh.write(M.peer_conf(p, [("hosta", "192.168.17.2", 65001), ("hostb", "192.168.17.3", 65001)]))
                    fh.flush()
                    r = subprocess.run([bird, "-p", "-c", fh.name], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, f"{p['name']}: {r.stderr}")
        dmzctl = os.environ.get("DMZCTL") or shutil.which("dmzctl")
        if dmzctl:
            for node in ("hosta", "hostb"):
                with tempfile.NamedTemporaryFile("w", suffix=".yml") as fh:
                    fh.write(json.dumps(rigcfg.bgp_ha_multi(node, MACS)))
                    fh.flush()
                    r = subprocess.run([dmzctl, "validate", fh.name], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, f"{node}: {r.stdout}{r.stderr}")


if __name__ == "__main__":
    unittest.main()
