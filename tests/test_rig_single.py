"""The single-node lane (phase T, profile single, workflow rig-single-suite.yml): the profile, the wiring, the generated workflow, the DUT config and the pure helpers."""
import argparse
import contextlib
import io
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

import ci_run  # noqa: E402
import genwf  # noqa: E402
import rigcfg  # noqa: E402
import rigprofile  # noqa: E402
import suite  # noqa: E402
import suite_t  # noqa: E402
import suite_u  # noqa: E402

MACS = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19"}


class Profile(unittest.TestCase):
    def test_roles_and_labels(self):
        net = rigprofile.load_net("single")
        self.assertEqual(net["nodes"]["clic"]["ens18"], "10.77.5.175/24")
        self.assertEqual(net["nodes"]["clic"]["ens19"], "192.168.88.22/24")        # on isonet2, unused by the tests (owner 2026-11-13)
        self.assertEqual(net["nodes"]["cliw"], net["nodes"]["clic"])               # "clic is the coordinator for hostc"
        self.assertEqual(net["nodes"]["hostc"]["ens18"], "10.77.5.162/24")
        self.assertEqual(net["nodes"]["cli2"], rigprofile.load_net("")["nodes"]["cli2"])      # cli2 is rig-2's client, as in the main profile
        self.assertEqual([rigprofile.label(n, "single") for n in ("hostc", "cli2", "clic", "cliw")], ["rig2-host", "rig2-cli", "rig2-isp", "rig2-isp"])    # the runner labels are the host names since 2026-11-17

    def test_hostc_is_the_main_rigs(self):
        main = rigprofile.load_net("")
        self.assertEqual(rigprofile.load_net("single")["nodes"]["hostc"], main["nodes"]["hostc"])
        self.assertEqual(rigprofile.load_net("single")["client_net"], main["client_net"])

    def test_the_lan_address_of_cli2_is_in_the_duts_lan(self):
        cfg = rigcfg.single("hostc", MACS)
        self.assertTrue(suite_t.CLI2_LAN.startswith(cfg["lan"]["address"].rsplit(".", 1)[0] + "."))
        self.assertEqual(suite_t.CLI2_LAN, rigprofile.load_net("single")["nodes"]["cli2"]["ens19"])
        self.assertEqual(suite_t.DUT_LAN, cfg["lan"]["address"].split("/")[0])


class Wiring(unittest.TestCase):
    def test_phase_nodes_are_not_in_the_main_rig_workflow(self):
        self.assertEqual(suite.SINGLE_PHASE_NODES["T"], ["hostc", "cli2", "clic"])
        self.assertEqual(suite.SINGLE_PHASE_NODES["U"], ["hostc", "cli2", "clic"])
        self.assertNotIn("T", suite.PHASE_NODES)
        self.assertNotIn("U", suite.PHASE_NODES)
        self.assertEqual({p: n for p, n, _ in genwf.SINGLE_PHASES}, suite.SINGLE_PHASE_NODES)

    def test_blocks_name_known_nodes_and_are_unique(self):
        m = suite.load_phase("T")
        self.assertIs(m, suite_t)
        names = [b.name for b in m.blocks()]
        self.assertEqual(len(names), len(set(names)))
        for b in m.blocks():
            for k in b.funcs:
                self.assertIn(k, suite.SINGLE_PHASE_NODES["T"], (b.name, k))
        for n in m.PARTNERS:
            self.assertIn(n, suite.SINGLE_PHASE_NODES["T"])

    def test_the_blocks_the_lane_promises(self):
        names = [b.name for b in suite_t.blocks()]
        for want in ("apply", "daemon-path", "serve", "api", "tf", "audit", "s8-names"):
            self.assertIn(want, names)
        self.assertLess(names.index("serve"), names.index("api"))        # the listener is up before cli2 calls it
        self.assertLess(names.index("api"), names.index("audit"))        # the audit log is read after the calls

    def test_the_lan_calls_are_cli2s_and_the_wan_probes_clics(self):
        by = {b.name: b for b in suite_t.blocks()}
        self.assertEqual(sorted(by["api"].funcs), ["cli2", "clic"])
        self.assertIs(by["api"].funcs["cli2"], suite_t.c_api)
        self.assertIs(by["api"].funcs["clic"], suite_t.w_api)         # API.wan-closed is probed from the WAN side
        self.assertIs(by["tf"].funcs["cli2"], suite_t.c_tf)
        self.assertIs(by["tf"].funcs["clic"], suite_t.w_tf)           # T.TF.*.effect is probed from the WAN side
        self.assertEqual(sorted(by["s8-names"].funcs), ["cli2"])
        self.assertEqual(suite.role_of("clic"), "wan")
        self.assertEqual(suite.role_of("cli2"), "client")


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        genwf.PROFILE, genwf.rigprofile.PROFILE = "single", "single"
        try:
            old = genwf.COORD_ADDR
            genwf.COORD_ADDR = rigprofile.load_net("single")["nodes"]["cliw"]["ens18"].split("/")[0]
            cls.text = genwf.build()
        finally:
            genwf.COORD_ADDR = old
            genwf.PROFILE, genwf.rigprofile.PROFILE = "", ""
        cls.wf = yaml.safe_load(cls.text)

    def test_the_file_is_current_and_the_others_are_unchanged(self):
        for args in (["--profile", "single"], [], ["--profile", "sa"]):
            cp = subprocess.run([sys.executable, os.path.join(RIG, "genwf.py"), *args, "--check"])
            self.assertEqual(cp.returncode, 0, f"run python3 tests/rig/genwf.py {' '.join(args)}")

    def test_own_group_and_input_default(self):
        self.assertEqual(self.wf["name"], "rig-single-suite")
        self.assertEqual(self.wf["concurrency"]["group"], "rig")           # hostc and cli2 are rig-2's: Forgejo queues it behind every rig-1/rig-2 run
        self.assertFalse(self.wf["concurrency"]["cancel-in-progress"])
        self.assertEqual(self.wf[True]["workflow_dispatch"]["inputs"]["suite"]["default"], "phases: T")
        self.assertEqual(ci_run.rig_groups("rig-single-suite.yml"), {"single", "rig"})  # hostc and cli2 are rig-2's

    def test_the_coordinator_is_on_clic_and_every_job_runs_the_profile(self):
        jobs = self.wf["jobs"]
        self.assertEqual(jobs["coord"]["runs-on"], "rig2-isp")
        self.assertEqual(jobs["stop"]["runs-on"], "rig2-isp")
        for ph in "tuy":
            self.assertEqual([jobs[f"{ph}-{n}"]["runs-on"] for n in ("hostc", "cli2", "clic")], ["rig2-host", "rig2-cli", "rig2-isp"])
        for name, job in jobs.items():
            self.assertEqual(job["steps"][-1]["env"]["DMZ_RIG_PROFILE"], "single", name)
            if name != "coord":
                self.assertIn("http://10.77.5.175:8081/dmzd.tgz", next(st for st in job["steps"] if st.get("name", "").startswith("Fetch dmzd"))["run"], name)
        self.assertEqual(sorted(jobs["stop"]["needs"]), ["y-clean-cli2", "y-clean-clic", "y-clean-hostc"])
        self.assertEqual(sorted(jobs["y-hostc"]["needs"]), ["u-clean-cli2", "u-clean-clic", "u-clean-hostc"])
        self.assertEqual(sorted(jobs["u-hostc"]["needs"]), ["t-clean-cli2", "t-clean-clic", "t-clean-hostc"])
        self.assertNotIn("cliw", {j["runs-on"] for j in jobs.values()})


class PhaseU(unittest.TestCase):
    """Phase U (VLAN on hostc/cli2 over ens19) is wired only into the clic-coordinated single lane."""

    def test_only_the_single_lane_dispatches_it(self):
        self.assertNotIn("U", [p for p, _, _ in genwf.PHASES])                  # not in rig-suite.yml (cliw)
        self.assertNotIn("U", [p for p, _, _ in genwf.SA_PHASES])
        self.assertIn("U", [p for p, _, _ in genwf.SINGLE_PHASES])
        self.assertIn("U", suite.SINGLE_PHASE_NODES)
        self.assertIs(suite.load_phase("U"), suite_u)
        wf = os.path.join(ROOT, ".forgejo", "workflows")
        self.assertNotIn("--phase U", open(os.path.join(wf, "rig-suite.yml")).read())
        self.assertIn("--phase U --node cli2", open(os.path.join(wf, "rig-single-suite.yml")).read())

    def test_refused_off_the_single_profile(self):
        with mock.patch.dict(os.environ, {"DMZ_RIG_PROFILE": ""}), mock.patch.object(suite, "selected_phases", return_value=["U"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = suite.cmd_story(argparse.Namespace(phase="U", node="hostc"))
        self.assertEqual(rc, 2)
        self.assertIn("single-node lane only", out.getvalue())

    def test_the_blocks(self):
        self.assertEqual([b.name for b in suite_u.blocks()], ["apply", "state", "clients", "counters"])
        by = {b.name: b for b in suite_u.blocks()}
        self.assertEqual(sorted(by["apply"].funcs), ["clic", "hostc"])         # clic checks its services answer; hostc applies
        self.assertEqual(sorted(by["clients"].funcs), ["cli2"])                # the tagged client is cli2
        for b in suite_u.blocks():
            for k in b.funcs:
                self.assertIn(k, suite.SINGLE_PHASE_NODES["U"])
        self.assertEqual(sorted(suite_u.PARTNERS), sorted(suite.SINGLE_PHASE_NODES["U"]))

    def test_the_trunk_is_ens19_on_both_and_rig_1_is_unchanged(self):
        self.assertEqual((rigcfg.VLAN_NIC["hostc"], rigcfg.VLAN_NIC["cli2"], suite_u.NIC), ("ens19",) * 3)
        self.assertEqual((rigcfg.VLAN_NIC["hosta"], rigcfg.VLAN_NIC["cli1"]), ("ens21", "ens20"))

    def test_hostc_lan_is_vlan_20_on_ens19(self):
        cfg = rigcfg.vlan("hostc", MACS, suite_u.VID)
        self.assertEqual(cfg["links"][0], {"name": "ens19", "kind": "ethernet", "match": {"mac": MACS["ens19"]}, "mtu": 1500})
        self.assertIn({"name": "v20", "kind": "vlan", "parent": "ens19", "id": 20}, cfg["links"])
        self.assertEqual(cfg["lan"]["link"], "v20")
        self.assertEqual(cfg["lan"]["address"], suite_u.LAN + "/24")
        self.assertTrue(cfg["lan"]["dhcp"]["enabled"])
        self.assertEqual(cfg["lan"]["dhcp"]["reservations"][0]["ip"], suite_u.RES)
        self.assertEqual(cfg["wan"]["address"], "10.77.5.162/24")                # the WAN (clic's side) is untouched
        self.assertIn("vlan-hostc", [lb for lb, _, _ in rigcfg.all_configs()])    # validated by the real dmzctl like the others

    def test_hostc_config_of_the_other_phases_is_unchanged(self):
        self.assertNotIn("links", rigcfg.base("hostc", MACS))
        self.assertEqual(rigcfg.base("hostc", MACS)["lan"]["address"], "192.168.88.1/24")
        self.assertEqual(rigcfg.single("hostc", MACS)["lan"]["address"], "192.168.88.1/24")

    def test_untagged_and_wrong_vid_probes_are_answered_by_nobody(self):
        self.assertNotEqual(suite_u.WRONG_VID, suite_u.VID)
        calls = []
        t = mock.Mock()
        t.rec = lambda tid, st, msg: calls.append((tid, st))
        with mock.patch.object(suite_u.dhcpc, "discover_request", side_effect=suite_u.dhcpc.NoReply("none")), \
                mock.patch.object(suite_u.L, "in_ns", return_value=contextlib.nullcontext()):
            suite_u.probe_unanswered(t, "ens19", "untagged", "U12.untagged")
            suite_u.probe_unanswered(t, "vl10", "VLAN 10", "U12.wrong-vid")
        self.assertEqual(calls, [("U12.untagged", "PASS"), ("U12.wrong-vid", "PASS")])
        calls.clear()
        lease = mock.Mock(ip="10.20.0.100")
        with mock.patch.object(suite_u.dhcpc, "discover_request", return_value=lease), mock.patch.object(suite_u.L, "in_ns", return_value=contextlib.nullcontext()):
            suite_u.probe_unanswered(t, "vl10", "VLAN 10", "U12.wrong-vid")
        self.assertEqual(calls, [("U12.wrong-vid", "FAIL")])                    # a lease on the wrong VLAN is a leak


class Config(unittest.TestCase):
    def test_api_is_open_on_the_lan_only(self):
        cfg = rigcfg.single("hostc", MACS)
        self.assertIn("api", cfg["firewall"]["lan_to_local"])              # R-API-8
        self.assertNotIn("api", cfg["firewall"]["wan_to_local"])           # wan_to_local refuses it
        self.assertTrue(cfg["lan"]["dns"]["register_leases"])              # S-8 needs the names registered
        self.assertNotIn("api", rigcfg.base("hostc", MACS)["firewall"]["lan_to_local"])     # the other phases are unchanged

    def test_it_is_among_the_validated_configs(self):
        self.assertIn("single-hostc", [lb for lb, _, _ in rigcfg.all_configs()])


class Helpers(unittest.TestCase):
    def test_parse_reads_status_and_body(self):
        st, body = suite_t._parse(b'HTTP/1.1 413 Request Entity Too Large\r\nContent-Type: application/json\r\n\r\n{"limit": 4194304}\n')
        self.assertEqual(st, 413)
        self.assertEqual(json.loads(body)["limit"], suite_t.BODY_LIMIT)
        self.assertEqual(suite_t._parse(b"")[0], None)

    def test_jload_finds_json_in_chunked_framing(self):
        self.assertEqual(suite_t.jload("1c\r\n{\"version\": \"1.0.0\"}\r\n0\r\n"), {"version": "1.0.0"})
        self.assertIsNone(suite_t.jload("not json"))


if __name__ == "__main__":
    unittest.main()
