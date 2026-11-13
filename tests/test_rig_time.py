"""The rig's time service (docs/spec/time.md R-TIME-15, Q-TIME-1, tests/rig/TIME): the sources in the rig's documents, the coordinators' chrony, the pure judges of the TM blocks."""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

import yaml

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import collect_node  # noqa: E402
import dhcpc  # noqa: E402
import rigcfg  # noqa: E402
import rigprofile  # noqa: E402
import rigtime  # noqa: E402
import suite_n  # noqa: E402
import suite_tm  # noqa: E402
import suitelib as L  # noqa: E402

TRACK_OK = "A0000000,coord,8,1700000000.1,-0.000012,0.000001,0.000100,1.0,0.1,0.2,0.001,0.002,64.0,Normal"
TRACK_UNSYNC = "00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Not synchronised"
TRACK_LOCAL = "7F7F0101,,10,1700000000.1,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Normal"
SOURCES = "^,*,10.77.5.165,8,6,377,12,-0.000010,-0.000012,0.0003\n^,?,10.77.5.175,0,6,0,-,0.0,0.0,0.0"


class Sources(unittest.TestCase):
    """R-TIME-15: every schema 2 document of the rig lists the coordinators, and nothing else, as its time sources."""

    def test_main_rig_lists_cliw_then_clic(self):
        self.assertEqual(rigcfg.time_servers("hosta"), ["10.77.5.165", "10.77.5.175"])
        self.assertEqual(rigcfg.time_servers("hostb"), rigcfg.time_servers("hosta"))

    def test_rig_2_lists_clic_then_cliw(self):
        self.assertEqual(rigcfg.time_servers("hostc"), ["10.77.5.175", "10.77.5.165"])

    def test_sa_rig_lists_sa_isp_only(self):
        with mock.patch.object(rigprofile, "PROFILE", "sa"):
            self.assertEqual(rigcfg.time_servers("hosta"), ["10.77.9.163"])
            self.assertEqual(rigcfg.time_servers("hostb"), ["10.77.9.163"])

    def test_the_addresses_come_from_the_profiles(self):
        """Nothing is hard-coded: the answer is the profiles' own coordinator entries."""
        self.assertEqual(rigcfg.coordinator(""), rigprofile.load_net("")["nodes"]["cliw"]["ens18"].split("/")[0])
        self.assertEqual(rigcfg.coordinator("single"), rigprofile.load_net("single")["nodes"]["cliw"]["ens18"].split("/")[0])
        self.assertEqual(rigcfg.coordinator("single", "clic"), rigcfg.coordinator("single"))
        self.assertEqual(rigcfg.coordinator("sa"), rigprofile.load_net("sa")["nodes"]["cliw"]["ens18"].split("/")[0])
        self.assertIsNone(rigcfg.coordinator("", "clic"))        # the main profile has no clic: the address comes from the single profile

    def test_every_schema_2_config_has_time_servers_and_no_pool(self):
        seen = 0
        for label, node, cfg in rigcfg.all_configs():
            if cfg.get("schema_version") != 2:
                self.assertNotIn("time", cfg, label)             # R-TIME-1: a schema 1 document may not carry the key
                continue
            seen += 1
            self.assertEqual(cfg["time"], {"servers": rigcfg.time_servers(node)}, label)
            for s in cfg["time"]["servers"]:
                self.assertRegex(s, r"^10\.77\.\d+\.\d+$", label)       # an address of a rig coordinator, never a pool name
            self.assertNotIn("pool", yaml.safe_dump(cfg["time"]), label)
        self.assertGreater(seen, 20)

    def test_the_n_phase_documents_carry_it_too(self):
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}
        for cfg in (rigcfg.n_pair("hosta", macs), rigcfg.n_pair("hostb", macs, shared=True), rigcfg.n_single("hostc", macs),
                    rigcfg.single("hostc", macs), rigcfg.vlan("hostc", macs), rigcfg.zones("hosta", macs), rigcfg.ha_ll("hosta", macs)):
            self.assertIn("servers", cfg["time"])


class CoordinatorConf(unittest.TestCase):
    def test_default_arch_file_keeps_the_upstream(self):
        orig = "# comment\npool pool.ntp.org iburst\nallow 1.2.3.0/24\nmakestep 1.0 3\ndriftfile /var/lib/chrony/drift\nrtcsync\nport 123\n"
        conf = rigtime.render_conf(orig)
        self.assertIn("pool pool.ntp.org iburst", conf)             # the host's clock still comes from its own sync
        self.assertIn("driftfile /var/lib/chrony/drift", conf)
        self.assertNotIn("allow 1.2.3.0/24", conf)                  # the host's own serving lines are replaced by the rig's
        self.assertNotIn("makestep 1.0 3", conf)
        self.assertNotIn("port 123", conf)
        self.assertEqual(conf.count("makestep"), 1)
        self.assertIn("local stratum 8", conf)
        self.assertIn("makestep 1 3", conf)
        for n in rigtime.ALLOW:
            self.assertIn(f"allow {n}", conf)

    def test_no_upstream_is_fine(self):
        conf = rigtime.render_conf("")
        self.assertIn("local stratum 8", conf)
        self.assertNotIn("\nserver ", conf)
        self.assertNotIn("\npool ", conf)

    def test_the_rig_networks_are_allowed(self):
        import ipaddress
        for node in ("10.77.5.160", "10.77.9.160", "100.64.77.10"):                  # DUT underlay addresses and the fake ISP's lease
            self.assertTrue(any(ipaddress.ip_address(node) in ipaddress.ip_network(n) for n in rigtime.ALLOW), node)


class FakeRun:
    def __init__(self, active=False, enabled=False, timesyncd=True, installed=True, tracking_ok=True):
        self.calls, self.active, self.enabled, self.timesyncd, self.installed, self.tracking_ok = [], active, enabled, timesyncd, installed, tracking_ok

    def __call__(self, cmd, timeout=60):
        c = cmd if isinstance(cmd, str) else " ".join(cmd)
        self.calls.append(c)
        if c == "command -v chronyd":
            return (0 if self.installed else 1), ""
        if c == "systemctl is-active chronyd.service":
            return 0, "active" if self.active else "inactive"
        if c == "systemctl is-enabled chronyd.service":
            return 0, "enabled" if self.enabled else "disabled"
        if c == "systemctl is-active systemd-timesyncd.service":
            return 0, "active" if self.timesyncd else "inactive"
        if c.startswith("pacman -S"):
            self.installed = True
        if c.startswith("chronyc -c tracking"):
            return (0, TRACK_OK) if self.tracking_ok else (1, "506 Cannot talk to daemon")
        return 0, ""


class CoordinatorSetup(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.kw = dict(conf=f"{self.d}/chrony.conf", saved=f"{self.d}/orig", prev=f"{self.d}/prev.json", state=self.d)
        with open(self.kw["conf"], "w") as fh:
            fh.write("pool pool.ntp.org iburst\nrtcsync\n")

    def test_setup_is_idempotent_and_keeps_the_original_once(self):
        run = FakeRun()
        with mock.patch.object(rigtime.time, "sleep"):
            ok, detail = rigtime.setup(run, **self.kw)
            self.assertTrue(ok, detail)
            first = open(self.kw["conf"]).read()
            ok2, _ = rigtime.setup(run, **self.kw)
        self.assertTrue(ok2)
        self.assertEqual(open(self.kw["conf"]).read(), first)       # the second run derives from the saved original, not from its own output
        self.assertEqual(first.splitlines().count("local stratum 8"), 1)
        self.assertEqual(open(self.kw["saved"]).read(), "pool pool.ntp.org iburst\nrtcsync\n")
        self.assertIn("systemctl restart chronyd.service", run.calls)
        self.assertEqual(json.load(open(self.kw["prev"]))["active"], False)       # recorded before the first change, never overwritten

    def test_a_missing_package_is_installed(self):
        run = FakeRun(installed=False)
        with mock.patch.object(rigtime.time, "sleep"), mock.patch.object(rigtime.os.path, "exists", side_effect=lambda p: p.startswith(self.d) and os.path.lexists(p)):
            ok, detail = rigtime.setup(run, **self.kw)
        self.assertTrue(ok, detail)
        self.assertIn("pacman -S --needed --noconfirm chrony", run.calls)
        self.assertIn("chrony installed", detail)

    def test_chronyd_that_does_not_answer_is_a_failure(self):
        with mock.patch.object(rigtime.time, "sleep"):
            ok, detail = rigtime.setup(FakeRun(tracking_ok=False), **self.kw)
        self.assertFalse(ok)
        self.assertIn("cannot talk", detail)

    def test_teardown_puts_the_host_back(self):
        run = FakeRun(active=False, timesyncd=True)
        with mock.patch.object(rigtime.time, "sleep"):
            rigtime.setup(run, **self.kw)
        run2 = FakeRun()
        ok, _ = rigtime.teardown(run2, **self.kw)
        self.assertTrue(ok)
        self.assertEqual(open(self.kw["conf"]).read(), "pool pool.ntp.org iburst\nrtcsync\n")
        self.assertIn("systemctl stop chronyd.service", run2.calls)
        self.assertIn("systemctl start systemd-timesyncd.service", run2.calls)
        self.assertFalse(os.path.exists(self.kw["prev"]))

    def test_teardown_keeps_a_chronyd_that_was_running(self):
        run = FakeRun(active=True, enabled=True)
        with mock.patch.object(rigtime.time, "sleep"):
            rigtime.setup(run, **self.kw)
        run2 = FakeRun()
        rigtime.teardown(run2, **self.kw)
        self.assertIn("systemctl restart chronyd.service", run2.calls)
        self.assertNotIn("systemctl stop chronyd.service", run2.calls)
        self.assertNotIn("systemctl disable chronyd.service", run2.calls)

    def test_teardown_without_setup_does_nothing(self):
        run = FakeRun()
        self.assertTrue(rigtime.teardown(run, **self.kw)[0])
        self.assertEqual(run.calls, [])

    def test_the_coordinator_steps_are_wired(self):
        import suite
        with mock.patch.object(suite.rigtime, "setup", return_value=(True, "x")) as su, mock.patch.object(suite.rigtime, "teardown", return_value=(True, "y")) as td:
            self.assertTrue(suite.coord_time())
            su.assert_called_once()
            with mock.patch.object(suite.L, "stop_unit"):
                self.assertEqual(suite.cmd_coord_stop(None), 0)
            td.assert_called_once()


class Parsers(unittest.TestCase):
    def test_tracking(self):
        tr = rigtime.parse_tracking(TRACK_OK)
        self.assertEqual((tr["stratum"], tr["synced"], tr["local"], tr["refid"]), (8, True, False, "A0000000"))
        self.assertFalse(rigtime.parse_tracking(TRACK_UNSYNC)["synced"])
        loc = rigtime.parse_tracking(TRACK_LOCAL)
        self.assertTrue(loc["synced"] and loc["local"])                 # stratum 10 and `Normal`, but it is its own clock
        self.assertIsNone(rigtime.parse_tracking(""))
        self.assertIsNone(rigtime.parse_tracking("506 Cannot talk to daemon"))

    def test_sources(self):
        rows = rigtime.parse_sources(SOURCES)
        self.assertEqual([(r["addr"], r["state"], r["reach"]) for r in rows], [("10.77.5.165", "*", 0o377), ("10.77.5.175", "?", 0)])
        self.assertEqual([r["addr"] for r in rigtime.reachable_to(rows, ["10.77.5.165", "10.77.5.175"])], ["10.77.5.165"])
        self.assertEqual(rigtime.source_addrs(rows), ["10.77.5.165", "10.77.5.175"])

    def test_refid_of_an_address(self):
        self.assertEqual(rigtime.refid_of("192.168.17.1"), "C0A81101")

    def test_wait_sync_returns_when_synced(self):
        outs = iter([(0, TRACK_UNSYNC), (0, ""), (0, TRACK_UNSYNC), (0, TRACK_OK)])
        calls = []

        def run(cmd, timeout=10):
            calls.append(cmd)
            return next(outs) if cmd[1] == "-c" else (0, "")
        clock = iter(range(0, 100))
        ok, secs, tr = rigtime.wait_sync(run, timeout=45, sleep=lambda s: None, clock=lambda: next(clock))
        self.assertTrue(ok)
        self.assertEqual(tr["stratum"], 8)
        self.assertIn(["chronyc", "burst", "4/4"], calls)

    def test_wait_sync_is_bounded_and_refuses_the_orphan_fallback(self):
        clock = iter(range(0, 1000))
        ok, secs, tr = rigtime.wait_sync(lambda c, timeout=10: (0, TRACK_LOCAL) if c[1] == "-c" else (0, ""), timeout=10, sleep=lambda s: None, clock=lambda: next(clock))
        self.assertFalse(ok)
        self.assertGreaterEqual(secs, 10)

    def test_wait_sync_is_a_no_op_without_chronyd(self):
        self.assertEqual(rigtime.wait_sync(lambda c, timeout=10: (1, "506"), timeout=45), (False, 0.0, None))


class Sntp(unittest.TestCase):
    def test_request_shape(self):
        pkt = rigtime.ntp_request(1700000000.5)
        self.assertEqual(len(pkt), 48)
        self.assertEqual(pkt[0], 0x23)                                  # LI 0, VN 4, mode 3
        sec, frac = struct.unpack("!II", pkt[40:48])
        self.assertEqual(sec - rigtime.NTP_EPOCH, 1700000000)
        self.assertAlmostEqual(frac / 2 ** 32, 0.5, places=3)

    def _reply(self, stratum, when):
        sec = int(when) + rigtime.NTP_EPOCH
        return bytes([0x24, stratum]) + b"\0" * 38 + struct.pack("!II", sec, int((when % 1) * 2 ** 32))

    def test_reply(self):
        r = rigtime.ntp_reply(self._reply(9, 1700000000.25), received=1700000000.0)
        self.assertEqual((r["stratum"], r["mode"]), (9, 4))
        self.assertAlmostEqual(r["offset"], 0.25, places=3)
        self.assertIsNone(rigtime.ntp_reply(b"short"))
        self.assertIsNone(rigtime.ntp_reply(bytes([0x23]) + b"\0" * 47))        # a client packet is not a reply

    def test_query_against_a_local_server_and_a_silent_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        stop = []

        def serve():
            srv.settimeout(0.2)
            while not stop:
                try:
                    data, addr = srv.recvfrom(512)
                except OSError:
                    continue
                import time
                srv.sendto(self._reply(8, time.time()), addr)
        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            r = rigtime.sntp_query("127.0.0.1", timeout=1.0, tries=1, port=port)
            self.assertEqual(r["stratum"], 8)
            self.assertLess(abs(r["offset"]), 1.0)
        finally:
            stop.append(1)
            th.join()
            srv.close()
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        try:
            self.assertIsNone(rigtime.sntp_query("127.0.0.1", timeout=0.2, tries=2, port=silent.getsockname()[1]))
        finally:
            silent.close()


class Judges(unittest.TestCase):
    def test_doctor_time(self):
        ok = json.dumps({"exit": 0, "findings": [{"check": "time.sync", "level": "ok", "text": "synchronised"}]})
        bad = json.dumps({"exit": 2, "findings": [{"check": "time.sync", "level": "defect", "alert": "AL-TIME-1", "text": "x"}]})
        self.assertEqual(suite_tm.doctor_time(ok)[1]["level"], "ok")
        self.assertEqual(suite_tm.doctor_time(ok)[2], [])
        self.assertEqual(suite_tm.doctor_time(bad)[0], 2)
        self.assertEqual(len(suite_tm.doctor_time(bad)[2]), 1)
        self.assertEqual(suite_tm.doctor_time("not json"), (None, None, []))

    RULESET = '''chain input {
    iifname "ens19" udp dport 123 accept comment "ntp"
    iifname { "ens19", "wg0" } udp dport 53 accept
    iifname "ens19" ip saddr 192.168.17.3 udp dport 123 accept comment "HA peer: ntp follower"
}'''

    def test_ntp_rules_follow_the_lan_only(self):
        self.assertEqual(len(suite_tm.ntp_rule_lines(self.RULESET)), 2)
        self.assertEqual(suite_tm.wan_ntp_rules(self.RULESET, {"ens18", "wan0"}), [])

    def test_a_wan_ntp_rule_is_found(self):
        bad = self.RULESET + '\n    iifname "ens18" udp dport 123 accept\n    iifname { "ens19", "wan0" } udp dport 123 accept\n    iifname "wgr0" udp dport 123 accept'
        self.assertEqual(len(suite_tm.wan_ntp_rules(bad, {"ens18", "wan0"})), 3)

    def test_drop_log_counter(self):
        self.assertEqual(suite_tm.drop_log_packets("chain drop_log {\n  counter packets 17 bytes 1020 drop\n}"), 17)
        self.assertIsNone(suite_tm.drop_log_packets("chain nothing {}"))

    def test_stratum_ok(self):
        tr = rigtime.parse_tracking(TRACK_OK)
        self.assertTrue(suite_tm.stratum_ok(tr))
        self.assertFalse(suite_tm.stratum_ok(rigtime.parse_tracking(TRACK_UNSYNC)))
        tr10 = dict(tr, stratum=10)
        self.assertFalse(suite_tm.stratum_ok(tr10))
        self.assertTrue(suite_tm.stratum_ok(tr10, follower=True))        # a shared-WAN standby is one above the active node


class Blocks(unittest.TestCase):
    NODES = {"hosta", "hostb", "cli1", "hostc", "cli2", "cliw"}

    def test_the_tm_blocks_are_in_phase_n_before_n11(self):
        names = [b.name for b in suite_n.blocks(sa=False)]
        self.assertEqual(len(names), len(set(names)))
        tm = [n for n in names if n.startswith("tm")]
        self.assertEqual(tm[0], "tm1-sync")
        self.assertLess(names.index("n10"), names.index("tm1-sync"))
        self.assertLess(names.index("tm4-wan"), names.index("n11-iface"))
        self.assertNotIn("tm3-before", names)                              # TM3 is rig-sa only
        for b in suite_n.blocks(sa=False):
            self.assertTrue(set(b.funcs) <= self.NODES, (b.name, set(b.funcs) - self.NODES))

    def test_tm3_runs_on_the_sa_rig_without_hostc_and_cli2(self):
        blocks = suite_n.blocks(sa=True)
        names = [b.name for b in blocks]
        self.assertIn("tm3-before", names)
        self.assertLess(names.index("tm3-before"), names.index("tm4-wan"))
        for b in blocks:
            self.assertFalse(set(b.funcs) & {"hostc", "cli2"}, b.name)

    def test_every_block_has_the_nodes_it_needs(self):
        by = {b.name: b for b in suite_n.blocks(sa=False)}
        self.assertEqual(set(by["tm1-outage"].funcs) - {"hosta", "hostb", "hostc"}, {"cliw"})        # the coordinator stops its chrony while the DUTs watch
        self.assertEqual(set(by["tm2-on"].funcs), {"cli1", "cli2"})
        self.assertEqual(set(by["tm4-wan"].funcs), {"hosta", "hostb", "hostc", "cliw"})

    def test_the_documentation_names_the_blocks(self):
        self.assertIn("TM1..TM4", open(os.path.join(RIG, "suite_n.py")).read())


class Plumbing(unittest.TestCase):
    def test_dhcpc_asks_for_option_42_when_told_to(self):
        plain = dhcpc.parse(dhcpc.build(dhcpc.DISCOVER, 1, "02:00:00:cc:00:01"))["options"][55]
        self.assertNotIn(42, plain)
        asked = dhcpc.parse(dhcpc.build(dhcpc.DISCOVER, 1, "02:00:00:cc:00:01", params=suite_tm.OPT42_PARAMS))["options"][55]
        self.assertIn(42, asked)

    def test_a_lease_exposes_option_42(self):
        pkt = {"options": {1: bytes([255, 255, 255, 0]), 42: bytes([192, 168, 17, 1, 10, 0, 0, 1]), 53: bytes([5])}, "yiaddr": "192.168.17.100", "siaddr": "192.168.17.1"}
        self.assertEqual(dhcpc.Lease(pkt, "02:00:00:cc:00:01").ntp, ["192.168.17.1", "10.0.0.1"])
        pkt["options"].pop(42)
        self.assertEqual(dhcpc.Lease(pkt, "02:00:00:cc:00:01").ntp, [])

    def test_discover_request_passes_the_list_through(self):
        with mock.patch.object(dhcpc, "discover", return_value={"yiaddr": "1.2.3.4", "options": {}, "siaddr": "1.2.3.1"}) as d, mock.patch.object(dhcpc, "request") as r:
            dhcpc.discover_request("ens19", "02:00:00:cc:00:01", params=(1, 42))
        self.assertEqual(d.call_args.kwargs["params"], (1, 42))
        self.assertEqual(r.call_args.kwargs["params"], (1, 42))

    def test_the_first_doctor_after_an_apply_waits_for_chrony_once(self):
        t = L.Tests("T", "hosta")
        d = L.DUT("hosta", t)
        with mock.patch.object(L.rigtime, "wait_sync", return_value=(True, 3.0, {"stratum": 8})) as w, mock.patch.object(L.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="{}", stderr="")
            d.dmzctl(["doctor", "--json"])
            d.dmzctl(["doctor", "--json"])
            d.dmzctl(["status"])
            self.assertEqual(w.call_count, 1)
            d.time_settled = False                                         # an apply resets it
            d.dmzctl(["doctor"])
            self.assertEqual(w.call_count, 2)

    def test_other_commands_do_not_wait(self):
        d = L.DUT("hosta", L.Tests("T", "hosta"))
        with mock.patch.object(L.rigtime, "wait_sync") as w, mock.patch.object(L.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            d.dmzctl(["ha", "status"])
        w.assert_not_called()

    def test_apply_resets_the_settle_flag(self):
        d = L.DUT("hosta", L.Tests("T", "hosta"))
        d.time_settled = True
        with mock.patch.object(d, "write", side_effect=RuntimeError("stop here")):
            with self.assertRaises(RuntimeError):
                d.apply({})
        self.assertFalse(d.time_settled)

    def test_the_rollback_stops_dmzds_chrony(self):
        text = L.ROLLBACK_SH.format(state="/s", backup="/b", units="x", rigip="1.2.3.4")
        for needle in ("systemctl stop chronyd.service", "dmz-time.conf", "/usr/lib/dmz/time", "systemd-timesyncd"):
            self.assertIn(needle, text)

    def test_the_collector_reads_chrony(self):
        self.assertIn("chrony", collect_node.PACKAGES)
        with mock.patch.object(collect_node, "run", side_effect=lambda cmd, timeout=15: (0, TRACK_OK if "tracking" in cmd else (SOURCES if "sources" in cmd else "NTPSynchronized=yes"))), \
                mock.patch.object(collect_node.shutil, "which", return_value="/usr/bin/chronyc"):
            d = collect_node.sec_time(None)
        self.assertEqual(d["chronyc_tracking"], TRACK_OK)
        self.assertEqual(d["chronyc_sources"], SOURCES)
        with mock.patch.object(collect_node, "run", return_value=(0, "x")), mock.patch.object(collect_node.shutil, "which", return_value=None):
            self.assertNotIn("chronyc_tracking", collect_node.sec_time(None))

    def test_the_m_phase_sets_up_sa_isp(self):
        src = open(os.path.join(RIG, "suite_m.py")).read()
        self.assertIn("rigtime.setup()", src)
        self.assertIn("rigtime.teardown()", src)


if __name__ == "__main__":
    unittest.main()
