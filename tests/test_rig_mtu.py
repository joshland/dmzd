"""Owner decision 2026-11-13: "Let's fix all MTU's for all nodes to 1500 max." The networkd text and the inventory WARN."""
import json
import os
import sys
import unittest

RIG = os.path.join(os.path.dirname(__file__), "rig")
sys.path.insert(0, RIG)
import mtucheck  # noqa: E402
import netconf  # noqa: E402

PROFILES = ["network.json", "sa/network.json", "single/network.json", "mesh/network.json", "xrig/network.json"]


class Render(unittest.TestCase):
    def test_every_planned_nic_in_every_profile_gets_mtu_1500(self):
        for prof in PROFILES:
            spec = json.load(open(os.path.join(RIG, prof)))
            for node, nics in spec["nodes"].items():
                for nic, addr in nics.items():
                    t = netconf.render(nic, addr, spec["client_net"])
                    self.assertIn("[Link]\nMTUBytes=1500\n", t, f"{prof} {node}:{nic}")
                    self.assertLess(t.index("[Link]"), t.index("[Network]"))

    def test_unplanned_nics_are_capped_by_dropin_and_link(self):
        self.assertIn("MTUBytes=1500", netconf.render_mtu_dropin())
        self.assertIn("[Link]", netconf.render_mtu_dropin())
        # report-38: the unplanned catch-all NIC (DHCP, no server) must not hold up network-online (and so Kea and keepalived) for 120 s after every boot
        self.assertIn("RequiredForOnline=no", netconf.render_mtu_dropin())
        link = netconf.render_mtu_link()
        self.assertIn("OriginalName=en*", link)
        self.assertIn("MTUBytes=1500", link)
        self.assertTrue(netconf.CATCHALL_DROPIN.endswith("20-ethernet.network.d/10-rig-mtu.conf"))
        self.assertTrue(netconf.MTU_LINK.endswith(".link"))

    def test_rendering_is_deterministic(self):
        self.assertEqual(netconf.mtu_files(), netconf.mtu_files())


class Inventory(unittest.TestCase):
    def test_flags_only_non_lo_links_above_1500(self):
        nics = {"lo": {"mtu": 65536}, "ens18": {"mtu": 9100}, "ens19": {"mtu": 1500}, "he0": {"mtu": 1480}, "x": {"mtu": None}}
        self.assertEqual(mtucheck.over_limit(nics), [("ens18", 9100)])
        w = mtucheck.warn_lines("hostc", nics)
        self.assertEqual(len(w), 1)
        self.assertTrue(w[0].startswith("WARN mtu hostc: ens18"))
        self.assertEqual(mtucheck.warn_lines("hostc", {"ens18": {"mtu": 1500}}), [])


class RunnerRestart(unittest.TestCase):
    """Run 813: repair_base rewrote hosta's base inside the S job and the scheduled runner restart killed the torture driver."""
    todo = {"ens18": ("10.0.0.5/24", "/p", "t")}

    def test_only_a_new_ens18_address_restarts_the_runner(self):
        self.assertTrue(netconf.needs_runner_restart(self.todo, ["10.0.0.9/24"], False))
        self.assertFalse(netconf.needs_runner_restart(self.todo, ["10.0.0.5/24"], False))
        self.assertFalse(netconf.needs_runner_restart({"ens19": ("10.1.0.5/24", "/p", "t")}, [], False))

    def test_never_from_inside_a_job(self):
        self.assertFalse(netconf.needs_runner_restart(self.todo, [], True))


if __name__ == "__main__":
    unittest.main()
