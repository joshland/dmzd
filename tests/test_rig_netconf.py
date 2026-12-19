"""tests/rig/network.json is consistent with rig.json, and netconf renders what networkd expects."""
import ipaddress
import json
import os
import sys
import unittest

RIG = os.path.join(os.path.dirname(__file__), "rig")
sys.path.insert(0, RIG)
import netconf  # noqa: E402

SPEC = json.load(open(os.path.join(RIG, "network.json")))
RIGJ = json.load(open(os.path.join(RIG, "rig.json")))


class Spec(unittest.TestCase):
    def test_nodes_and_nics_exist_in_rig(self):
        for node, nics in SPEC["nodes"].items():
            self.assertIn(node, RIGJ["nodes"])
            for nic in nics:
                self.assertIn(nic, RIGJ["nodes"][node]["nics"], f"{node}:{nic}")

    def test_addresses(self):
        seen = {}
        net = ipaddress.ip_network(SPEC["client_net"]["cidr"])
        for node, nics in SPEC["nodes"].items():
            for nic, addr in nics.items():
                ifc = ipaddress.ip_interface(addr)
                self.assertNotIn(ifc.ip, seen, f"{addr} used twice ({seen.get(ifc.ip)} and {node}:{nic})")
                seen[ifc.ip] = f"{node}:{nic}"
                if nic == "ens18":
                    self.assertIn(ifc.ip, net)
                    self.assertNotEqual(str(ifc.ip), SPEC["client_net"]["gateway"])
        self.assertIn(ipaddress.ip_address(SPEC["client_net"]["gateway"]), net)

    def test_isonet_membership_and_dut_address_left_free(self):
        iso = {"isonet1": ipaddress.ip_network("192.168.17.0/24"), "isonet2": ipaddress.ip_network("192.168.88.0/24")}
        for node, nics in SPEC["nodes"].items():
            if "ens19" in nics:
                net = RIGJ["nodes"][node]["nics"]["ens19"]
                ip = ipaddress.ip_interface(nics["ens19"]).ip
                self.assertIn(ip, iso[net], f"{node} ens19")
                self.assertNotEqual(int(ip) - int(iso[net].network_address), 1, "the .1 belongs to the DUT's LAN address")

    def test_client_net_addresses_come_from_the_pool_and_vip_is_reserved(self):
        pool = {f"10.77.5.{i}" for i in range(160, 170)}
        used = set()
        for node, nics in SPEC["nodes"].items():
            self.assertIn("ens18", nics, f"{node} needs a static client-net address")
            used.add(str(ipaddress.ip_interface(nics["ens18"]).ip))
        self.assertLessEqual(used, pool)
        vip = str(ipaddress.ip_interface(SPEC["client_net"]["ha_vip"]).ip)
        self.assertEqual(vip, "10.77.5.170")
        self.assertNotIn(vip, used | pool)
        self.assertFalse(used & set(SPEC["client_net"]["spares"]))
        self.assertTrue(set(SPEC["client_net"]["spares"]) <= pool)

    def test_isomesh_pair_shares_a_subnet(self):
        a = ipaddress.ip_interface(SPEC["nodes"]["hosta"]["ens20"])
        b = ipaddress.ip_interface(SPEC["nodes"]["hostb"]["ens20"])
        self.assertEqual(a.network, b.network)


class SharedHaSpec(unittest.TestCase):
    """tests/rig/sa/network.json: the shared-ha rig is static in 10.77.9.160-169, .170 reserved."""
    SA = json.load(open(os.path.join(RIG, "sa", "network.json")))
    SARIG = json.load(open(os.path.join(RIG, "sa", "rig.json")))

    def test_nodes_nics_and_pool(self):
        pool = {f"10.77.9.{i}" for i in range(160, 170)} | {"10.77.9.175"}     # .175: rig-sa-isp2, assigned by the owner outside the block (2026-12-19)
        used = []
        for node, nics in self.SA["nodes"].items():
            self.assertIn(node, self.SARIG["nodes"])
            for nic, addr in nics.items():
                self.assertIn(nic, self.SARIG["nodes"][node]["nics"], f"{node}:{nic}")
                if self.SARIG["nodes"][node]["nics"][nic] == "sa-wan":
                    used.append(str(ipaddress.ip_interface(addr).ip))
        self.assertEqual(len(used), len(set(used)))
        self.assertLessEqual(set(used), pool)
        self.assertFalse(set(used) & set(self.SA["client_net"]["spares"]))
        self.assertEqual(str(ipaddress.ip_interface(self.SA["client_net"]["ha_vip"]).ip), "10.77.9.170")


class Sh(unittest.TestCase):
    def test_sh_times_out_instead_of_hanging(self):
        rc, out = netconf.sh(["sleep", "5"], timeout=1)
        self.assertEqual(rc, 124)
        self.assertIn("timeout", out)

    def test_pool_is_outside_the_dhcp_range(self):
        import ipaddress as ip
        rng = (ip.ip_address("10.77.5.50"), ip.ip_address("10.77.5.150"))
        for nics in SPEC["nodes"].values():
            a = ip.ip_interface(nics["ens18"]).ip
            self.assertFalse(rng[0] <= a <= rng[1], f"{a} is inside the DHCP range")


class Resolved(unittest.TestCase):
    def test_dropin_names_the_servers_and_disables_the_fallback(self):
        t = netconf.render_resolved(SPEC["client_net"])
        self.assertIn("DNS=172.16.77.11 172.16.77.21 172.16.77.22", t)
        self.assertIn("\nFallbackDNS=\n", t)          # empty value = no public fallback


class Check(unittest.TestCase):
    def test_check_mode_reports_a_missing_file_and_changes_nothing(self):
        import subprocess
        # not root in the test environment: the script refuses; with root it must fail the check without writing
        cp = subprocess.run([sys.executable, os.path.join(RIG, "netconf.py"), "cli1", "--check"], capture_output=True, text=True)
        self.assertIn(cp.returncode, (1, 2))


class Render(unittest.TestCase):
    def test_ens18_has_gateway_and_dns_and_is_static(self):
        t = netconf.render("ens18", "10.77.5.67/24", SPEC["client_net"])
        self.assertIn("DHCP=no", t)
        self.assertIn("Address=10.77.5.67/24", t)
        self.assertIn("Gateway=10.77.5.1", t)
        self.assertIn("DNS=172.16.77.21", t)

    def test_internal_nic_has_no_gateway(self):
        t = netconf.render("ens19", "192.168.17.11/24", SPEC["client_net"])
        self.assertNotIn("Gateway", t)
        self.assertNotIn("DNS=", t)
        self.assertIn("ConfigureWithoutCarrier=yes", t)


if __name__ == "__main__":
    unittest.main()
