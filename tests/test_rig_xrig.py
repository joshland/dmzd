"""Phase X (cross-rig WireGuard with HA): the profile, the phase's wiring, the generated workflow and the pure helpers its blocks judge with."""
import inspect
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

import yaml

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import genwf  # noqa: E402
import rigcfg  # noqa: E402
import rigprofile  # noqa: E402
import suite  # noqa: E402
import suite_s  # noqa: E402
import suite_x  # noqa: E402
import suitelib as L  # noqa: E402

MACS = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20"}
NODES = ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"]


def load(name):
    with open(os.path.join(RIG, name)) as fh:
        return json.load(fh)


class Profile(unittest.TestCase):
    def test_addresses_and_labels_come_from_the_two_rigs(self):
        x, main, sa = load("xrig/network.json"), load("network.json"), load("sa/network.json")
        for n in ("hosta", "hostb", "cli1"):
            self.assertEqual(x["nodes"][n], sa["nodes"][sa["roles"][n]], n)
        for n in ("hostc", "cli2", "cliw"):
            self.assertEqual(x["nodes"][n], main["nodes"][n], n)
        self.assertEqual(x["client_net"], sa["client_net"])
        self.assertEqual(x["client_nets"], {"main": main["client_net"], "sa": sa["client_net"]})
        self.assertEqual([x["labels"][n] for n in NODES], ["sa-a", "sa-b", "sa-cli", "hostc", "cli2", "cliw"])      # the profile file keeps the logical names; rigprofile.label() turns them into the runner labels
        for n in ("hosta", "hostb", "cli1"):
            self.assertEqual(x["labels"][n], sa["labels"][n])

    def test_the_two_client_nets_do_not_overlap_and_the_lans_differ(self):
        x = load("xrig/network.json")
        self.assertNotEqual(x["client_nets"]["main"]["cidr"], x["client_nets"]["sa"]["cidr"])
        self.assertNotEqual(suite_x.REMOTE["A"], suite_x.REMOTE["C"])
        self.assertEqual(rigcfg.LAN["hosta"] + ".0/24", suite_x.REMOTE["C"])          # what hostc routes to the pair is the pair's LAN
        self.assertEqual(rigcfg.LAN["hostc"] + ".0/24", suite_x.REMOTE["A"])

    def test_the_profile_loads_and_labels_resolve(self):
        net = rigprofile.load_net("xrig")
        self.assertEqual(net["nodes"]["cliw"]["ens18"], "10.77.5.165/24")        # the coordinator is the main rig's
        self.assertEqual(net["nodes"]["hosta"]["ens18"], "10.77.9.160/24")
        self.assertEqual([rigprofile.label(n, "xrig") for n in NODES], ["rig-sa-a", "rig-sa-b", "rig-sa-cli", "rig2-host", "rig2-cli", "rig1-isp"])

    def test_the_main_and_sa_profiles_are_unchanged(self):
        self.assertEqual(rigprofile.label("hosta", ""), "rig1-hosta")        # since 2026-11-17 the label is the host name
        self.assertEqual(rigprofile.label("hosta", "sa"), "rig-sa-a")


class Wiring(unittest.TestCase):
    def test_phase_x_is_not_in_the_main_workflow_tables(self):
        self.assertNotIn("X", suite.PHASE_NODES)
        self.assertEqual(suite.XRIG_PHASE_NODES, {"X": NODES, "IP": NODES})
        self.assertEqual(suite.ALL_PHASE_NODES["X"], NODES)
        self.assertEqual({p: n for p, n, _ in genwf.XRIG_PHASES}, suite.XRIG_PHASE_NODES)
        self.assertEqual({p: n for p, n, _ in genwf.PHASES}, suite.PHASE_NODES)

    def test_the_phase_has_the_runner_interface(self):
        self.assertIs(suite.load_phase("X"), suite_x)
        self.assertIsInstance(suite_x.PARTNERS, dict)
        for n, p in suite_x.PARTNERS.items():
            self.assertIn(n, NODES)
            self.assertIn(p, NODES)

    def test_block_names_are_unique_and_funcs_name_known_nodes(self):
        names = [b.name for b in suite_x.blocks()]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "apply")
        self.assertLessEqual({"ha-up", "clients", "rw-enrol", "s2s-add", "s2s-key", "ha-sync", "s2s-probe", "rw-probe", "failover-soft", "failover-hard", "rw-clean"},
                             set(names))
        for b in suite_x.blocks():
            self.assertTrue(b.funcs, b.name)
            for k in b.funcs:
                self.assertTrue(k in ("dut", "client", "wan") or k in NODES, (b.name, k))

    def test_a_story_refuses_to_run_outside_the_profile(self):
        with mock.patch.dict(os.environ, {"DMZ_RIG_PROFILE": ""}), mock.patch.object(suite, "selected_phases", return_value=["X"]):
            self.assertEqual(suite.cmd_story(mock.Mock(phase="X", node="cliw")), 2)

    def test_every_dut_block_follows_the_deadman(self):
        """Every block a firewall runs is preceded by the dead-man timer: run_phase re-arms it before each DUT block, and the first block with a
        DUT function is `apply`, whose function arms it (DUT.prepare) before it changes anything."""
        self.assertIn("L.rearm_deadman()", inspect.getsource(suite.run_phase))
        self.assertIn("if role == \"dut\"", inspect.getsource(suite.run_phase))
        blocks = suite_x.blocks()
        first = next(b for b in blocks if any(k in ("dut", "hosta", "hostb", "hostc") for k in b.funcs))
        self.assertEqual(first.name, "apply")
        self.assertIn(".prepare()", inspect.getsource(first.funcs["dut"]))
        src = inspect.getsource(suite_x.d_apply)
        self.assertLess(src.index(".prepare()"), src.index("d.apply("))
        for n in ("hosta", "hostb", "hostc"):
            self.assertEqual(suite.role_of(n), "dut")
        self.assertEqual((suite.role_of("cli1"), suite.role_of("cli2"), suite.role_of("cliw")), ("client", "client", "wan"))

    def test_every_dut_function_is_in_a_block_after_apply_or_apply_itself(self):
        seen_apply = False
        for b in suite_x.blocks():
            if b.name == "apply":
                seen_apply = True
            duts = [k for k in b.funcs if k in ("dut", "hosta", "hostb", "hostc")]
            if duts:
                self.assertTrue(seen_apply, b.name)

    def test_limits_are_phase_ws(self):
        self.assertEqual((suite_x.SOFT_LIMIT, suite_x.HARD_LIMIT), (suite_s.SOFT_LIMIT, suite_s.HARD_LIMIT))


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = genwf.build_xrig()
        cls.wf = yaml.safe_load(cls.text)

    def test_the_file_is_current_and_the_others_are_unchanged(self):
        for args in (["--xrig"], [], ["--profile", "sa"]):
            cp = subprocess.run([sys.executable, os.path.join(RIG, "genwf.py"), *args, "--check"])
            self.assertEqual(cp.returncode, 0, f"run python3 tests/rig/genwf.py {' '.join(args)}")
        self.assertEqual(open(genwf.XRIG_OUT).read(), self.text)

    def test_dispatch_only_group_rig_and_the_input_default(self):
        self.assertEqual(list(self.wf[True]), ["workflow_dispatch"])           # PyYAML reads `on:` as True
        self.assertEqual(self.wf["concurrency"]["group"], "rig")
        self.assertFalse(self.wf["concurrency"]["cancel-in-progress"])
        self.assertEqual(self.wf[True]["workflow_dispatch"]["inputs"]["suite"]["default"], "phases: X")
        self.assertEqual(self.wf["name"], "rig-xrig-suite")

    def test_jobs_run_on_the_runner_labels_and_in_a_chain(self):
        jobs = self.wf["jobs"]
        want = {"x-hosta": "rig-sa-a", "x-hostb": "rig-sa-b", "x-cli1": "rig-sa-cli", "x-hostc": "rig2-host", "x-cli2": "rig2-cli", "x-cliw": "rig1-isp"}
        for j, label in want.items():
            self.assertEqual(jobs[j]["runs-on"], label, j)
            self.assertEqual(jobs[j]["needs"], ["coord"], j)
            clean = jobs[j.replace("x-", "x-clean-")]
            self.assertEqual(clean["runs-on"], label)
            self.assertEqual(sorted(clean["needs"]), sorted(want))
        self.assertEqual(jobs["coord"]["runs-on"], "rig1-isp")
        self.assertEqual(jobs["stop"]["runs-on"], "rig1-isp")
        self.assertEqual(sorted(jobs["stop"]["needs"]), sorted(f"ip-clean-{n}" for n in NODES))       # phase IP (R-IPSEC-20) follows X in the same workflow
        for n in NODES:
            self.assertEqual(sorted(jobs[f"ip-{n}"]["needs"]), sorted(f"x-clean-{m}" for m in NODES), n)

    def test_every_job_runs_the_cross_rig_profile_and_the_main_coordinator(self):
        for name, job in self.wf["jobs"].items():
            step = job["steps"][-1]
            self.assertEqual(step["env"]["DMZ_RIG_PROFILE"], "xrig", name)
        for name, job in self.wf["jobs"].items():
            if name != "coord":
                self.assertIn("http://10.77.5.165:8081/dmzd.tgz", next(st for st in job["steps"] if st.get("name", "").startswith("Fetch dmzd"))["run"], name)

    def test_the_header_warns_about_both_rigs(self):
        self.assertIn("BOTH rigs", self.text)


class Configs(unittest.TestCase):
    def test_the_pair_shares_the_vip_and_dials_it(self):
        a, b, c = (rigcfg.xrig(n, MACS) for n in ("hosta", "hostb", "hostc"))
        self.assertEqual(a["ha"]["vip"], b["ha"]["vip"])
        tun = a["vpn"]["remote"]["tunnels"][0]
        self.assertEqual(tun["endpoint"], f"{L.VIP_WAN}:{rigcfg.WAN_PORT}")
        self.assertEqual(tun, b["vpn"]["remote"]["tunnels"][0])
        self.assertNotIn("ha", c)
        self.assertEqual(c["vpn"]["remote"]["tunnels"][0]["endpoint"], f"{L.ip_of('hostc')}:{rigcfg.WAN_PORT}")

    def test_the_default_endpoint_of_the_other_phases_is_unchanged(self):
        cfg = rigcfg.vpn(rigcfg.base("hosta", MACS), "hosta")
        self.assertEqual(cfg["vpn"]["remote"]["tunnels"][0]["endpoint"], f"{L.ip_of('hosta')}:{rigcfg.WAN_PORT}")

    def test_site_addressing_is_symmetric(self):
        (a_addr, a_peer), (c_addr, c_peer) = suite_x.ADDR["A"], suite_x.ADDR["C"]
        self.assertEqual(a_addr.split("/")[0], c_peer)
        self.assertEqual(c_addr.split("/")[0], a_peer)
        self.assertEqual(suite_x.ENDPOINT["C"], f"{L.VIP_WAN}:{suite_x.S2S_PORT}")
        self.assertEqual(suite_x.ENDPOINT["A"], f"{L.ip_of('hostc')}:{suite_x.S2S_PORT}")
        self.assertEqual(L.ip_of("hosta").rsplit(".", 1)[0], L.VIP_WAN.rsplit(".", 1)[0])       # the pair's WAN VIP is on the sa client net

    def test_xrig_configs_are_among_the_validated_ones(self):
        labels = [lb for lb, _, _ in rigcfg.all_configs()]
        for n in ("hosta", "hostb", "hostc"):
            self.assertIn(f"xrig-{n}", labels)


class Helpers(unittest.TestCase):
    def test_handshake_age_reads_wg_output(self):
        now = 1_000_000
        with mock.patch.object(suite_x.time, "time", return_value=now), \
                mock.patch.object(suite_x.L, "sh", return_value=(0, f"KEY1\t{now - 7}\nKEY2\t0")):
            self.assertEqual(suite_x.handshake_age("s2s", "hostc"), 7)
        with mock.patch.object(suite_x.L, "sh", return_value=(0, "KEY1\t0")):
            self.assertIsNone(suite_x.handshake_age("s2s", "hostc"))
        with mock.patch.object(suite_x.L, "sh", return_value=(1, "no such device")):
            self.assertIsNone(suite_x.handshake_age("s2s", "hostc"))

    def test_wait_handshake_wants_a_handshake_after_the_given_time(self):
        clock = {"t": 1000.0}
        with mock.patch.object(suite_x.time, "time", side_effect=lambda: clock["t"]), \
                mock.patch.object(suite_x.time, "sleep", side_effect=lambda s: clock.__setitem__("t", clock["t"] + s)), \
                mock.patch.object(suite_x, "handshake_age", side_effect=lambda ns, i: 30.0):       # the handshake was at t-30
            self.assertTrue(suite_x.wait_handshake("s2s", "x", 5, newer_than=900))
            self.assertFalse(suite_x.wait_handshake("s2s", "x", 5, newer_than=990))

    def test_keys_travel_as_an_archive_that_keeps_modes(self):
        import base64
        import io
        import tarfile
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/wg/wgr0", mode=0o700)
            with open(f"{d}/wg/wgr0/private.key", "w") as fh:
                fh.write("k\n")
            os.chmod(f"{d}/wg/wgr0/private.key", 0o600)
            out = subprocess.run(f"tar -C {d} -czpf - wg | base64 -w0", shell=True, capture_output=True, text=True).stdout
            tf = tarfile.open(fileobj=io.BytesIO(base64.b64decode(out)), mode="r:gz")
            modes = {m.name: m.mode & 0o777 for m in tf.getmembers()}
            self.assertEqual(modes["wg/wgr0/private.key"], 0o600)
            self.assertEqual(modes["wg/wgr0"], 0o700)


class QHA6(unittest.TestCase):
    """Run 35 follow-up: the pair's configs are schema v2 (the site peers are the master's, Q-HA-6), the diagnostics never print a key, and the
    road warrior's handshake check is fed with traffic."""

    def test_every_node_is_v2(self):
        # Q-CFG-5 (2026-11-05): schema v2 is the standard; hostc's config comes from an example, and the examples are v2 now
        for n in ("hosta", "hostb", "hostc"):
            self.assertEqual(rigcfg.xrig(n, MACS)["schema_version"], 2)

    def test_diag_prints_no_private_key(self):
        src = inspect.getsource(suite_x.diag)
        self.assertNotIn("dump", src)
        self.assertNotIn("showconf", src)
        for w in ("endpoints", "latest-handshakes", "transfer", "allowed-ips", "ip route", "ip -s link"):
            self.assertIn(w, src)

    def test_diag_runs_on_the_duts_only_and_at_the_failover_points(self):
        ran = []
        ctx = mock.Mock(node="cli1")
        with mock.patch.object(suite_x.L, "sh", side_effect=lambda *a, **k: ran.append(a) or (0, "")):
            suite_x.diag(ctx, "x")
            self.assertEqual(ran, [])
            ctx.node = "hostb"
            suite_x.diag(ctx, "x")
        self.assertTrue(any("wg show hostc endpoints" in a[0] for a in ran))
        self.assertTrue(any("wg show wgr0 latest-handshakes" in a[0] for a in ran))
        tl = inspect.getsource(suite_x.timeline)
        for label in ("-down", "-preempt", "-takeover", "-hosta-down", "-hosta-back"):
            self.assertIn(label, tl)

    def test_handshake_rw_is_fed_by_a_traffic_prober(self):
        tl = inspect.getsource(suite_x.timeline)
        self.assertIn('kick = L.Prober', tl)
        # Q-HA-7 (run 43): the prober pings a LAN host behind the pair; the tunnel's own address is answered by a node that lost the VIP and hides a dead path
        kick = tl.split('kick = L.Prober', 1)[1].split('\n', 1)[0]
        self.assertIn('RES["A"]', kick)
        self.assertNotIn('10.99.0.1', kick)
        self.assertIn('.handshake-rw', tl)

    def test_hostb_takes_part_in_the_probe_block(self):
        names = {b.name: b for b in suite_x.blocks()}
        self.assertIn("hostb", names["s2s-probe"].funcs)


if __name__ == "__main__":
    unittest.main()


class QHA7(unittest.TestCase):
    """Q-HA-7 (decided 2026-10-31): cli2 runs `dmz-client watch`, and the road warrior's outage limit is the watchdog's threshold plus 10 s."""

    def test_the_limit_covers_the_watchdog(self):
        self.assertEqual(suite_x.RW_EXTRA, suite_x.WATCH_THRESHOLD + 10)
        self.assertLess(suite_x.SOFT_LIMIT + suite_x.RW_EXTRA, suite_x.DOWN)
        self.assertLess(suite_x.HARD_LIMIT + suite_x.RW_EXTRA, suite_x.DOWN)

    def test_cli2_starts_and_stops_the_watchdog(self):
        enrol = inspect.getsource(suite_x.blk_rw_enrol)
        self.assertIn("watch", enrol)
        self.assertIn("--threshold", enrol)
        self.assertIn("rig-rw-watch", enrol)
        self.assertIn("rig-rw-watch", inspect.getsource(suite_x.blk_rw_clean))
