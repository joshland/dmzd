"""Phase M's IPv6 blocks (suite_m.py, mesh.py): the judges, the config transformation and the wiring. Behaviour under test: R-V6-13 (assign from routed),
R-RT-5 (IPv6 static route), R-VPN-32 (dual-stack site peer). The rig run is the proof; these keep the blocks from rotting."""
import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rig"))
import mesh as M  # noqa: E402
import suite_m as S  # noqa: E402

ROUTED = "2001:db8:b:659::/64"


def base_cfg():
    return {"wan": {"ipv6": {"mode": "tunnel", "tunnel": {"type": "he"}}},
            "lan": {"ipv6": {"prefix": ROUTED, "address": "2001:db8:b:659::2/64", "ra": True}}}


class ConfigTest(unittest.TestCase):
    def test_assign_replaces_prefix_and_adds_route(self):
        cfg = M.v6_features(base_cfg(), "rig1")
        self.assertEqual(cfg["wan"]["ipv6"]["tunnel"]["routed"], [ROUTED])
        self.assertEqual(cfg["lan"]["ipv6"]["assign"], 0)
        self.assertNotIn("prefix", cfg["lan"]["ipv6"])
        self.assertEqual(cfg["routes"], [{"to": M.V6_ROUTE_DEST["rig1"], "via": "2001:db8:b:659::50"}])

    def test_site_without_ipv6_is_unchanged(self):
        cfg = {"wan": {}, "lan": {}}
        self.assertEqual(M.v6_features(copy.deepcopy(cfg), "rig2"), cfg)

    def test_route_destination_is_outside_the_routed_space(self):
        for site, dest in M.V6_ROUTE_DEST.items():
            self.assertTrue(dest.startswith("fd00:"), site)
            self.assertTrue(M.V6_ROUTE_TARGET[site].startswith(dest.split("::")[0]), site)

    def test_only_phase_m_sets_it(self):
        src = open(os.path.join(HERE, "rig", "suite_m.py")).read()
        self.assertIn('ctx.phase == V6_PHASE', src)
        names = [b.name for b in S.setup_blocks()]
        self.assertFalse([n for n in names if n.startswith("m-v6")], "F, G, P and Q must not get the IPv6 blocks")
        full = [b.name for b in S.blocks()]
        for want in ("m-v6assign", "m-v6route-prep", "m-v6route", "m-v6s2s"):
            self.assertIn(want, full)
        self.assertLess(full.index("m-ipv6"), full.index("m-v6assign"))
        for f in ("suite_f.py", "suite_perf.py"):
            self.assertIn("MS.setup_blocks()", open(os.path.join(HERE, "rig", f)).read(), f)


class JudgeTest(unittest.TestCase):
    def test_assign(self):
        ok, _ = S.judge_assign(M.v6_features(base_cfg(), "rig1"), ROUTED)
        self.assertTrue(ok)
        ok, why = S.judge_assign(base_cfg(), ROUTED)
        self.assertIsNone(ok)
        self.assertIn("without", why)
        bad = M.v6_features(base_cfg(), "rig1")
        bad["lan"]["ipv6"]["assign"] = 1
        self.assertFalse(S.judge_assign(bad, ROUTED)[0])
        bad = M.v6_features(base_cfg(), "rig1")
        bad["wan"]["ipv6"]["tunnel"]["routed"] = ["2001:db8:c::/64"]
        self.assertFalse(S.judge_assign(bad, ROUTED)[0])

    def test_networkd_prefix(self):
        text = "[Network]\nAddress=2001:db8:b:659::2/64\n\n[IPv6Prefix]\nPrefix=2001:db8:b:659::/64\n"
        self.assertTrue(S.judge_networkd_prefix(text, ROUTED))
        self.assertFalse(S.judge_networkd_prefix(text, "2001:db8:c::/64"))
        self.assertFalse(S.judge_networkd_prefix("", ROUTED))

    def test_radvd_prefix(self):
        text = "interface ens19 {\n    prefix 2001:db8:b:659::/64 {\n        AdvOnLink on;\n    };\n};\n"
        self.assertTrue(S.judge_radvd_prefix(text, ROUTED))
        self.assertFalse(S.judge_radvd_prefix(text, "2001:db8:c::/64"))
        self.assertFalse(S.judge_radvd_prefix("", ROUTED))

    def test_v6route_block_has_client_evidence(self):
        blk = [b for b in S.blocks() if b.name == "m-v6route"][0]
        for c in S.V6_CLIENTS:
            self.assertIs(blk.funcs[c], S.m_v6route_cli, c)      # run 671: the client's packets and counters are what the failed ping needs
        for d in S.V6_DUTS:
            self.assertIs(blk.funcs[d], S.m_v6route, d)

    def test_v6route_diag_captures_neighbour_discovery(self):
        src = open(os.path.join(HERE, "rig", "suite_m.py")).read()
        # run 674: echo-only captures hid that cli1 could not resolve the firewalls' addresses; both ends now capture types 133 to 136 as well
        self.assertEqual(src.count("ip6[40]>=133 and ip6[40]<=136"), 2)

    def test_v6route_prep_flushes_and_resolves(self):
        want = [S.v6_pre(S.V6_SITES["rig1"]) + f"::{h}" for h in (1, 2, 3)]
        self.assertEqual(S.v6_firewall_addrs("rig1"), want)
        src = open(os.path.join(HERE, "rig", "suite_m.py")).read()
        prep = src.split("def m_v6route_prep")[1].split("def _v6_route_state")[0]
        self.assertLess(prep.index("ip -6 addr replace"), prep.index("neigh flush dev ens19"))   # run 677: flush after ::7 exists
        self.assertLess(prep.index("neigh flush dev ens19"), prep.index("ping -6 -n -c2 -W1 -I ens19"))

    def test_transfer_grew(self):
        pre = "KEY1\t1000\t2000\nKEY2\t5\t6\n"
        post = "KEY1\t1600\t2500\nKEY2\t5\t6\n"
        self.assertEqual(S.wg_transfer(pre), (1005, 2006))
        self.assertTrue(S.judge_transfer_grew(pre, post, 400))
        self.assertFalse(S.judge_transfer_grew(pre, post, 501))          # tx grew by 500 only
        self.assertFalse(S.judge_transfer_grew(pre, pre, 1))             # nothing moved: the ping went another way (the HE tunnel)
        self.assertFalse(S.judge_transfer_grew("", "", 1))

    def test_route(self):
        out = "fd00:dead:beef:1::/64 via 2001:db8:b:659::50 dev ens19 proto static metric 1024 pref medium\n"
        self.assertTrue(S.judge_route(out, "fd00:dead:beef:1::/64", "2001:db8:b:659::50"))
        self.assertFalse(S.judge_route(out, "fd00:dead:beef:1::/64", "2001:db8:b:659::5"))
        self.assertFalse(S.judge_route("", "fd00:dead:beef:1::/64", "2001:db8:b:659::50"))

    def test_allowed_ips(self):
        out = "PUBKEY=\t10.100.17.0/24 2001:db8:1f19:32d::/64 172.31.12.2/32\n"
        self.assertTrue(S.judge_allowed_ips(out, "2001:db8:1f19:32d::/64"))
        self.assertFalse(S.judge_allowed_ips(out, "2001:db8:1f19:32e::/64"))

    def test_v6_sites_are_the_two_he_sites(self):
        self.assertEqual(sorted(S.V6_SITES), ["rig1", "sa"])
        self.assertEqual(S.v6_pre(ROUTED), "2001:db8:b:659")


if __name__ == "__main__":
    unittest.main()
