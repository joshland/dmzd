# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/torture.py: the pure parts of phase S's torture extras (options, plan, counters, verdicts)."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "rig"))
import torture as T  # noqa: E402

RULESET = """table inet dmz {
    chain input {
        ct state invalid drop
        meta l4proto icmp icmp type { echo-request } add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } counter packets 40 bytes 3000 drop comment "ICMP flood limit per source"
        meta l4proto ipv6-icmp icmpv6 type echo-request add @icmp6_src { ip6 saddr limit rate over 10/second burst 10 packets } counter packets 2 bytes 100 drop
        iifname "wan0" tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 5/minute burst 5 packets } counter packets 7 bytes 400 drop
        iifname "lan0" counter packets 999 bytes 1 accept
        jump drop_log
    }
    chain drop_log {
        limit rate 100/second log prefix "dmz-drop: " group 1
        counter packets 5000 bytes 300000 drop
    }
}
"""


def opts(**kw):
    return lambda name, default: kw.get(name, default)


class Options(unittest.TestCase):
    def test_defaults_are_off(self):
        x = T.parse_opts(opts())
        self.assertEqual((x["abuse"], x["applies"], x["flapstorm"], x["holders"], x["flapminutes"], x["errors"]), (False, False, False, 0, 10, []))
        self.assertFalse(T.any_extra(x))

    def test_on_and_numbers(self):
        x = T.parse_opts(opts(abuse="on", applies="ON", flapstorm="on", holders=50000, flapminutes=12))
        self.assertTrue(T.any_extra(x))
        self.assertEqual((x["abuse"], x["applies"], x["flapstorm"], x["holders"], x["flapminutes"]), (True, True, True, 50000, 12))

    def test_bad_values_are_refused_and_reported(self):
        x = T.parse_opts(opts(holders=T.HOLDERS_MAX + 1, flapminutes=0))
        self.assertEqual((x["holders"], x["flapminutes"]), (0, 10))
        self.assertEqual(len(x["errors"]), 2)

    def test_dispatch_string_passes_the_workflow_filter(self):                  # genwf.py: letters, digits, space and : ; , . _ = -
        s = "phases: S; stress: vip; torture: on; abuse: on; applies: on; flapstorm: on; minutes: 60; failovers: on; holders: 50000; flapminutes: 10"
        self.assertEqual(re.sub(r"[A-Za-z0-9 :;,._=-]", "", s), "")

    def test_ports_and_conntrack_for_50000(self):
        self.assertTrue(T.needs_port_range(50000))
        self.assertFalse(T.needs_port_range(15000))
        self.assertGreater(T.conntrack_want(50000, 150), 50000 + 150 * 120)


class Plan(unittest.TestCase):
    X = {"abuse": True, "applies": True, "flapstorm": True, "flapminutes": 10}

    def test_sixty_minutes_fits_everything_in_order(self):
        tasks, dropped = T.plan(self.X, 3600, True, 50000)
        self.assertEqual(dropped, [])
        kinds = [k for _, k, _ in tasks]
        self.assertEqual([a for a, _, _ in tasks], sorted(a for a, _, _ in tasks))
        for k in ("applies", "abuse", "flapstorm"):
            self.assertEqual(kinds.count(k), 1)
        self.assertGreaterEqual(kinds.count("failover"), 2)
        self.assertEqual(kinds[0], "applies")

    def test_short_run_drops_with_a_reason(self):
        tasks, dropped = T.plan(self.X, 1200, False, 20)
        self.assertEqual([k for _, k, _ in tasks], ["applies"])
        self.assertEqual(sorted(k for k, _ in dropped), ["abuse", "flapstorm"])
        self.assertTrue(all("minutes" in why for _, why in dropped))

    def test_nothing_on_nothing_planned(self):
        self.assertEqual(T.plan({"abuse": False, "applies": False, "flapstorm": False, "flapminutes": 10}, 3600, False, 20), ([], []))


class Counters(unittest.TestCase):
    def test_parse(self):
        c = T.parse_counters(RULESET)
        self.assertEqual(c, {"drop_log": 5000, "icmp4_src": 40, "icmp6_src": 2, "ssh4_src": 7})

    def test_delta_and_reset(self):
        self.assertEqual(T.counter_delta({"drop_log": 10}, {"drop_log": 510})["drop_log"], 500)
        self.assertEqual(T.counter_delta({"drop_log": 900}, {"drop_log": 30})["drop_log"], 30)      # an apply recreated the table

    def test_moved(self):
        self.assertTrue(T.counters_moved({"drop_log": 5000}))
        self.assertFalse(T.counters_moved({"drop_log": 3, "icmp4_src": 0}))

    def test_cpu(self):
        a = "cpu  100 0 100 800 0 0 0 0 0 0"
        b = "cpu  200 0 200 1000 0 0 0 0 0 0"
        self.assertEqual(T.cpu_busy_pct(a, b), 50.0)
        self.assertEqual(T.cpu_busy_pct(a, a), 0.0)

    def test_ct_back(self):
        self.assertTrue(T.ct_back(50000, 51000))
        self.assertFalse(T.ct_back(50000, 60000))
        self.assertTrue(T.ct_back(100, 1900))


class AbuseVerdict(unittest.TestCase):
    GOOD = {"delta": {"drop_log": 90000}, "lan_sent": 270, "lan_lost": 0, "mgmt_base": "open", "mgmt_during": ["open"] * 100, "hb_n": 27, "hb_fail": 0,
            "role_changes": 0, "state_before": "MASTER", "state_after": "MASTER", "cpu_peak": 71.0, "cpu_avg": 40.0, "ct_base": 50000, "ct_end": 50100}

    def rows(self, **kw):
        return {i: ok for i, ok, _ in T.abuse_verdict(dict(self.GOOD, **kw))}

    def test_all_pass(self):
        self.assertTrue(all(self.rows().values()))

    def test_skip_when_no_tool(self):
        self.assertEqual(T.abuse_verdict({"skip": "hping3 is not installed"})[0][:2], ("S.abuse", None))

    def test_the_counters_are_judged_on_the_active_node_only(self):
        # runs 529 and 578: the flood hits the WAN address, which only the active node holds; the standby's counters cannot move
        self.assertTrue(self.rows(delta={"drop_log": 0}, state_before="BACKUP", state_after="BACKUP")["S.abuse.counters"])
        self.assertFalse(self.rows(delta={"drop_log": 0}, state_before="MASTER")["S.abuse.counters"])

    def test_the_management_probe_stays_under_the_ssh_limit_the_firewall_sets(self):
        # runs 528, 529, 578: 57 of 153 probes "unreachable", the same on both rigs and both nodes: the probe opened 30 new ssh connections a minute from one source, and the
        # rendered firewall allows 10 a minute (R-SEC-15, fwSSHRate); the limiter was doing its job
        self.assertLess(60 / T.ABUSE_MGMT_PROBE_S, 10)

    def test_the_lan_probe_targets_the_pairs_lan_address_not_the_client_net_gateway(self):
        # run 578: cli1 pinged the client-net gateway (10.77.x.1), an address beyond the pair that the shared-WAN rig's fake ISP does not route: 135 of 135 lost with no abuse
        self.assertEqual(T.ABUSE_LAN_TARGET, "192.168.17.1")

    def test_each_criterion_can_fail(self):
        self.assertFalse(self.rows(delta={"drop_log": 0})["S.abuse.counters"])
        self.assertFalse(self.rows(lan_lost=100)["S.abuse.lan"])
        self.assertFalse(self.rows(mgmt_during=["dropped"] * 50 + ["open"] * 50)["S.abuse.mgmt"])
        self.assertFalse(self.rows(role_changes=1)["S.abuse.noflip"])
        self.assertFalse(self.rows(state_after="BACKUP")["S.abuse.noflip"])
        self.assertFalse(self.rows(ct_end=90000)["S.abuse.conntrack"])

    def test_mgmt_falls_back_to_heartbeats_when_tcp22_is_closed(self):
        r = self.rows(mgmt_base="dropped", mgmt_during=["dropped"] * 10)
        self.assertTrue(r["S.abuse.mgmt"])
        self.assertFalse(self.rows(mgmt_base="dropped", hb_fail=20)["S.abuse.mgmt"])


class Applies(unittest.TestCase):
    def test_plan_is_clean_and_ten_long(self):
        p = T.apply_plan(10)
        self.assertEqual(len(p), 10)
        kinds = [k for k, _ in p]
        for a, b in (("fwd-add", "fwd-rm"), ("vlan-add", "vlan-rm")):
            self.assertEqual(kinds.count(a), kinds.count(b))
        self.assertEqual({"fwd-add", "dhcp", "vlan-add"} <= set(kinds), True)

    def test_truncated_plan_still_ends_clean(self):
        p = T.apply_plan(3)
        self.assertGreaterEqual(len(p), 3)
        kinds = [k for k, _ in p]
        self.assertEqual(kinds.count("fwd-add"), kinds.count("fwd-rm"))
        self.assertEqual(kinds.count("vlan-add"), kinds.count("vlan-rm"))

    def test_lost_inside_and_dip(self):
        wins = [(1000.0, 1030.0)]
        self.assertEqual(T.lost_inside([990.0, 1010.0, 1100.0], wins), 2)
        gaps = [(100.0, 2.0), (1005.0, 3.0)]            # offsets from t0 = 0 wall time 0 -> use t0 = 0
        self.assertEqual(T.worst_outage_in(gaps, 0.0, wins), 3.0)
        self.assertEqual(T.worst_outage_in([(100.0, 9.0)], 0.0, wins), 0.0)

    def test_verdict(self):
        wins = [(1.0, 2.0)]
        v = {i: ok for i, ok, _ in T.applies_verdict([("fwd-add", 0, 12.0)], 0, wins, 1.0)}
        self.assertTrue(all(v.values()))
        v = {i: ok for i, ok, _ in T.applies_verdict([("fwd-add", 1, 12.0)], 3, wins, 6.0)}
        self.assertFalse(any(v.values()))


class Storm(unittest.TestCase):
    def test_cycle(self):
        self.assertEqual(T.storm_actions(True, 5), ["flap", "keepalived", "guard", "bounce", "flap"])
        self.assertNotIn("bounce", T.storm_actions(False, 8))

    def test_last_action_can_be_a_guard_restart_RHA25(self):
        # run 646: the cycle ended on a guard restart, which wipes the damper (penalty 0, flaps 0); the verdict must remember
        # what the damper showed after a flap round (report-25), not read it once at the end
        n = 1
        while T.storm_actions(True, n)[-1] != "guard":
            n += 1
        self.assertEqual(T.storm_actions(True, n)[-1], "guard")
        fresh = {"path": "ha_link", "flapping": False, "penalty": 0.0, "flaps": 0}
        flapping = {"path": "ha_link", "flapping": True, "penalty": 2506.0, "flaps": 3}
        self.assertFalse(T.damper_held(fresh, "[]"))
        self.assertTrue(T.damper_held(flapping, "[]"))
        self.assertTrue(T.damper_held(fresh, '["AL-HA-25"]'))
        self.assertFalse(T.damper_held(None, "[]"))
        self.assertTrue(T.damper_seen([fresh, flapping, fresh], ["[]", "[]", "[]"]))
        self.assertFalse(T.damper_seen([fresh], ["[]"]))
        self.assertFalse(T.damper_seen([], []))

    def test_limit_from_doc(self):
        self.assertEqual(T.role_limit_from({"role_limit": {"changes": 2}}), 2)
        self.assertEqual(T.role_limit_from({}), T.ROLE_LIMIT_DEFAULT)
        self.assertEqual(T.role_limit_from({"role_limit": {"changes": "x"}}), T.ROLE_LIMIT_DEFAULT)

    def test_verdict(self):
        ok = {i: o for i, o, _ in T.storm_verdict(3, 4, ["MASTER", "BACKUP"], 0, False)}
        self.assertTrue(all(ok.values()))
        bad = {i: o for i, o, _ in T.storm_verdict(9, 4, ["MASTER", "MASTER"], 1, True)}
        self.assertFalse(any(bad.values()))
        self.assertFalse({i: o for i, o, _ in T.storm_verdict(1, 4, ["BACKUP", "BACKUP"], 0, False)}["S.flapstorm.one-master"])


if __name__ == "__main__":
    unittest.main()
