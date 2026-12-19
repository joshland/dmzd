# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/deb_stage.py, the pure parts, and its workflow (rig-deb-a, Q-PKG-9)."""
import os
import subprocess
import sys
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import deb_stage as D  # noqa: E402

ADDR = [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
        {"ifname": "ens18", "addr_info": [{"family": "inet", "local": "10.77.9.41", "prefixlen": 24, "scope": "global"}]}]
ROUTE = [{"dst": "default", "gateway": "10.77.9.1", "dev": "ens18"}]


class Pure(unittest.TestCase):
    def test_wan_facts(self):
        self.assertEqual(D.wan_facts(ADDR, ROUTE), {"address": "10.77.9.41/24", "gateway": "10.77.9.1"})
        self.assertIsNone(D.wan_facts(ADDR, ROUTE, nic="ens19"))
        self.assertEqual(D.wan_facts(ADDR, []), {"address": "10.77.9.41/24", "gateway": None})

    def test_keep_names(self):
        node = "wan:\n  match: {mac: \"aa\"}\n  name: wan0 # the interface ens18 is renamed to this\n  address: 10.77.9.41/24\n" \
               "lan:\n  match: {mac: \"bb\"}\n  name: lan0 # the interface ens19 is renamed to this\n  address: 192.168.1.1/24\n"
        out = D.keep_names(node)
        doc = yaml.safe_load(out)
        self.assertNotIn("links", doc)
        self.assertEqual(yaml.safe_load(D.wan_link(node))["links"], [{"name": "ens18", "kind": "ethernet", "match": {"mac": "aa"}, "mtu": 1500}])
        self.assertEqual(doc["wan"]["link"], "ens18")
        self.assertNotIn("match", doc["wan"])
        self.assertIn("  name: ens19\n", out)
        self.assertIn("  address: 192.168.96.1/24\n", out)
        self.assertIn("  address: 10.77.9.41/24\n", out)

    def test_keep_zone_opens_wan_ssh(self):
        draft = "firewall:\n  lan_to_wan: allow\n  wan_to_local: [icmp]\n  lan_to_local: [ssh, dhcp, dns, icmp]\nzones:\n  lan0: {}\n"
        out = D.keep_zone(draft)
        self.assertIn("  wan_to_local: [icmp, ssh]\n", out)
        self.assertIn("firewall:\n  hold_ssh: all\n", out)
        self.assertEqual(D.keep_zone(out).count("hold_ssh"), 1)

    def test_keep_zone(self):
        out = D.keep_zone("schema_version: 2\nzones:\n  lan0:\n    dhcp: {range: \"x\"}\n", upstream=["9.9.9.9"])
        doc = yaml.safe_load(out)
        self.assertIn("ens19", doc["zones"])
        self.assertEqual(D.keep_zone("zones:\n  lan0:\n    dhcp: {range: \"192.168.1.100 - 192.168.1.199\"}\n").count("192.168.96."), 2)
        self.assertEqual(doc["dns"], {"upstream": {"mode": "forward", "servers": ["9.9.9.9"]}})
        self.assertNotIn("dns:", D.keep_zone("zones:\n  lan0: {}\n"))

    def test_path_failures(self):
        self.assertEqual(D.path_failures(["stage1.doctor", "stage1.post.address", "stage1.unit.dnsdist", "stage1.reach"]), ["stage1.post.address", "stage1.reach"])
        self.assertEqual(D.path_failures(["stage1.doctor"]), [])

    def test_build_of(self):
        m = "      dmzd | 2.1.95~t1729 | https://x dmzd-testing/main amd64 Packages\n      dmzd | 2.1.95~t1731 | https://x\n      dmzd | 2.1.94~t1727 | https://x\n"
        self.assertEqual(D.build_of("2.1.95", m), "2.1.95~t1731")
        self.assertEqual(D.build_of("2.1.94", m), "2.1.94~t1727")
        self.assertIsNone(D.build_of("2.1.9", m))

    def test_deadman_script_parses_and_restores(self):
        s = D.deadman_script({"address": "10.77.9.41/24", "gateway": "10.77.9.1"})
        self.assertEqual(subprocess.run(["sh", "-n"], input=s, text=True).returncode, 0)
        for want in ("sh /usr/lib/dmz/takeover-rollback.sh", "systemctl unmask networking.service ifup@.service", "restart ifup@ens18.service",
                     "ip addr add 10.77.9.41/24 dev ens18", "ip route replace default via 10.77.9.1 dev ens18"):
            self.assertIn(want, s)


class Workflow(unittest.TestCase):
    def test_dispatch_only_group_deb_on_deb_a(self):
        wf = yaml.safe_load(open(os.path.join(ROOT, ".forgejo/workflows/rig-deb-a-stage.yml")))
        on = wf.get("on", wf.get(True))
        self.assertEqual(list(on), ["workflow_dispatch"])
        self.assertEqual(wf["concurrency"]["group"], "deb")
        for job in wf["jobs"].values():
            self.assertEqual(job["runs-on"], "rig-deb-a")


if __name__ == "__main__":
    unittest.main()
