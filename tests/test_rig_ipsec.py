# SPDX-License-Identifier: GPL-2.0-only
"""Phase IP (cross-rig IPsec, R-IPSEC-20): the wiring, the configuration, the block table and the pure helpers its blocks judge with."""
import inspect
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import genwf  # noqa: E402
import phasenames  # noqa: E402
import rigcfg  # noqa: E402
import suite  # noqa: E402
import suite_ip  # noqa: E402
import suite_x  # noqa: E402
import suite_x  # noqa: E402
import suitelib as L  # noqa: E402

MACS = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20"}
NODES = ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"]

SAS = """ip: #7, ESTABLISHED, IKEv2, 1f2e3d4c5b6a7988_i* 8897a6b5c4d3e2f1_r
  local  'fw-a' @ 10.77.9.170[4500]
  remote 'fw-c' @ 10.77.5.160[4500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 120s ago, rekeying in 3300s
  ip: #12, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    installed 120s ago, rekeying in 3000s, expires in 3480s
    in  c1a2b3d4,   5120 bytes,    40 packets,     3s ago
    out 0a1b2c3d,   6144 bytes,    44 packets,     3s ago
    local  192.168.17.0/24
    remote 192.168.88.0/24
"""


class Wiring(unittest.TestCase):
    def test_the_phase_is_on_the_cross_rig_profile_with_the_nodes_of_x(self):
        self.assertEqual(suite.XRIG_PHASE_NODES["IP"], NODES)
        self.assertEqual({p: n for p, n, _ in genwf.XRIG_PHASES}, suite.XRIG_PHASE_NODES)
        self.assertNotIn("IP", suite.PHASE_NODES)
        self.assertIs(suite.load_phase("IP"), suite_ip)

    def test_the_phase_has_a_short_name(self):
        self.assertEqual(phasenames.BY_NAME["ipsec"], "IP")

    def test_a_story_refuses_to_run_outside_the_profile(self):
        with mock.patch.dict(os.environ, {"DMZ_RIG_PROFILE": ""}), mock.patch.object(suite, "selected_phases", return_value=["IP"]):
            self.assertEqual(suite.cmd_story(mock.Mock(phase="IP", node="cliw")), 2)

    def test_partners_are_phase_xs(self):
        self.assertEqual(suite_ip.PARTNERS, suite_x.PARTNERS)


class Blocks(unittest.TestCase):
    def test_names_are_unique_and_the_blocks_of_r_ipsec_20_are_there(self):
        names = [b.name for b in suite_ip.blocks()]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "apply")
        self.assertLessEqual({"s2s-up", "s2s-probe", "rekey", "perf", "failover-soft", "failover-hard"}, set(names))
        for b in suite_ip.blocks():
            self.assertTrue(b.funcs, b.name)
            for k in b.funcs:
                self.assertTrue(k in ("dut", "client", "wan") or k in NODES, (b.name, k))

    def test_apply_arms_the_deadman_before_it_applies_and_uses_the_ipsec_config(self):
        first = suite_ip.blocks()[0]
        self.assertIs(first.funcs["dut"], suite_ip.d_apply)
        self.assertIn("rigcfg.ipsec", inspect.getsource(suite_ip.d_apply))
        src = inspect.getsource(suite_x.d_apply)
        self.assertLess(src.index(".prepare()"), src.index("d.apply("))
        self.assertIn("(build or rigcfg.xrig)", src)

    def test_every_dut_function_comes_after_apply(self):
        seen = False
        for b in suite_ip.blocks():
            seen = seen or b.name == "apply"
            if any(k in ("dut", "hosta", "hostb", "hostc") for k in b.funcs):
                self.assertTrue(seen, b.name)

    def test_the_secret_is_written_where_the_validator_allows_it(self):
        self.assertTrue(rigcfg.IPSEC_PSK.startswith("/etc/dmz/ipsec/"))

    def test_ids_are_in_the_phase(self):
        src = inspect.getsource(suite_ip)
        import re
        for tid in re.findall(r'rec\(f?"(IP\.[A-Za-z.\-]+)', src):
            self.assertTrue(tid.startswith("IP."), tid)


class Config(unittest.TestCase):
    def test_the_pair_dials_hostc_from_the_vip_and_hostc_dials_the_vip(self):
        a, b, c = (rigcfg.ipsec(n, MACS)["ipsec"]["tunnels"][0] for n in ("hosta", "hostb", "hostc"))
        self.assertEqual(a, b)
        self.assertEqual((a["local"], c["local"]), ("vip", "node"))
        self.assertEqual(a["peer"], L.ip_of("hostc"))
        self.assertEqual(c["peer"], L.VIP_WAN)
        self.assertEqual(a["local_networks"], c["peer_networks"])
        self.assertEqual(a["peer_networks"], c["local_networks"])
        self.assertEqual(a["name"], suite_ip.TUN)

    def test_r_ipsec_26_the_pair_initiates_and_hostc_answers(self):
        a, c = (rigcfg.ipsec(n, MACS)["ipsec"]["tunnels"][0] for n in ("hosta", "hostc"))
        self.assertTrue(a.get("initiate", True))
        self.assertIs(c["initiate"], False)
        self.assertEqual((a["unique"], c["unique"]), ("replace", "replace"))     # R-IPSEC-27

    def test_the_policy_is_the_site_policy_of_phase_x_and_denies_ssh(self):
        t = rigcfg.ipsec("hosta", MACS)["ipsec"]["tunnels"][0]
        for key, side in (("outbound", "to"), ("inbound", "from")):
            self.assertEqual(t[key]["default"], "deny")
            ports = [p for r in t[key]["rules"] if r.get("proto") == "tcp" for p in r["ports"]]
            self.assertEqual(sorted(ports), [80, 5201, 9000])      # 5201: the iperf3 of IP.PERF (run 1513)
            self.assertTrue(all(side in r for r in t[key]["rules"]))
            self.assertNotIn(22, ports)

    def test_the_configs_are_among_the_validated_ones_and_keep_phase_xs_road_warrior(self):
        labels = [lb for lb, _, _ in rigcfg.all_configs()]
        for n in ("hosta", "hostb", "hostc"):
            self.assertIn(f"ipsec-{n}", labels)
            self.assertIn("vpn", rigcfg.ipsec(n, MACS))
        self.assertNotIn("ipsec", rigcfg.xrig("hosta", MACS))

    def test_no_secret_is_in_the_configuration(self):
        self.assertNotIn(suite_ip.PSK, repr(rigcfg.ipsec("hosta", MACS)))


class Helpers(unittest.TestCase):
    def test_parse_sas(self):
        s = suite_ip.parse_sas(SAS)
        self.assertEqual((s["ike"], s["child"], s["ike_id"], s["child_spi"], s["n"]), (True, True, "7", "c1a2b3d4", 1))

    def test_parse_sas_reads_the_spi_of_a_child_on_an_xfrm_interface(self):
        # run 1513: swanctl prints the if_id after the SPI, so the SPI was None and IP.REKEY.spi could never pass
        s = suite_ip.parse_sas("ip: #4, ESTABLISHED, IKEv2, abc\n  ip: #3, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n"
                               "    in  c4f1b2c0 (-|0x00ffb3c6),  1234 bytes,    10 packets\n    out ca5d1e22 (-|0x00ffb3c6),  1 bytes\n")
        self.assertEqual((s["ike_id"], s["child_spi"], s["n"]), ("4", "c4f1b2c0", 1))

    def test_underlay_split_counts_esp_and_ike_and_names_plaintext(self):
        esp, inner = suite_ip.underlay_split(
            "t IP 10.77.9.170 > 10.77.5.162: ESP(spi=0xca5d1e22,seq=0x1), length 120\n"
            "t IP 10.77.9.170.4500 > 10.77.5.162.4500: UDP-encap: ESP(spi=0x1,seq=0x2), length 100\n"
            "t IP 10.77.9.170.500 > 10.77.5.162.500: isakmp: child_sa\n"
            "t IP 192.168.88.50 > 192.168.17.50: ICMP echo request\n")
        self.assertEqual(esp, 3)
        self.assertEqual(len(inner), 1)
        self.assertIn("192.168.88.50 > 192.168.17.50", inner[0])

    def test_parse_sas_with_none_or_half_open(self):
        self.assertEqual(suite_ip.parse_sas("")["n"], 0)
        s = suite_ip.parse_sas("ip: #3, CONNECTING, IKEv2, aa_i* 00_r\n")
        self.assertEqual((s["ike"], s["child"]), (False, False))
        half = suite_ip.parse_sas("ip: #3, ESTABLISHED, IKEv2, aa_i* bb_r\n")
        self.assertEqual((half["ike"], half["child"]), (True, False))

    def test_loss_and_rates(self):
        self.assertEqual(suite_ip.loss_of(3000, 3000), 0.0)
        self.assertAlmostEqual(suite_ip.loss_of(200, 198), 1.0)
        self.assertEqual(suite_ip.loss_of(0, 0), 0.0)
        self.assertEqual(suite_ip.iperf_bps({"end": {"sum_received": {"bits_per_second": 9.4e8}}}), 9.4e8)
        self.assertEqual(suite_ip.iperf_bps({"error": "unable to connect"}), 0.0)
        self.assertEqual(suite_ip.iperf_bps(None), 0.0)

    def test_wait_sa_needs_a_different_ike_sa_when_asked(self):
        old = {"ike": True, "child": True, "ike_id": "7", "child_spi": "a", "n": 1}
        new = dict(old, ike_id="9")
        with mock.patch.object(suite_ip, "sas", side_effect=[old, new]), mock.patch.object(suite_ip.time, "sleep"):
            self.assertTrue(suite_ip.wait_sa(30, newer_ike="7"))
        with mock.patch.object(suite_ip, "sas", return_value={"ike": False, "child": False, "ike_id": None, "child_spi": None, "n": 0}), \
                mock.patch.object(suite_ip.time, "sleep"), mock.patch.object(suite_ip.time, "time", side_effect=[0, 0, 1, 2, 99]):
            self.assertFalse(suite_ip.wait_sa(5))

    def test_a_standby_holds_nothing(self):
        with mock.patch.object(suite_ip.L, "sh", return_value=(3, "inactive\ninactive")), mock.patch.object(suite_ip, "sas", return_value=suite_ip.parse_sas("")):
            self.assertTrue(suite_ip.holds_none())
        with mock.patch.object(suite_ip.L, "sh", return_value=(0, "active\ninactive")), mock.patch.object(suite_ip, "sas", return_value=suite_ip.parse_sas(SAS)):
            self.assertFalse(suite_ip.holds_none())


class PeerLine(unittest.TestCase):
    def test_only_the_peer_line_is_judged(self):
        # run 1555: the peer was reachable, a NOT elsewhere in the status failed it
        out = "role         BACKUP\npeer         10.254.0.1 reachable on ens20\nsync         NOT configured\n"
        self.assertEqual(suite_x.peer_line(out), "peer         10.254.0.1 reachable on ens20")
        self.assertEqual(suite_x.peer_line("role BACKUP\n"), "")


if __name__ == "__main__":
    unittest.main()
