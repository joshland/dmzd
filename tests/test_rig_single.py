"""The single-node lane (phase T, profile single, workflow rig-single-suite.yml): the profile, the wiring, the generated workflow, the DUT config and the pure helpers."""
import json
import os
import subprocess
import sys
import unittest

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

MACS = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19"}


class Profile(unittest.TestCase):
    def test_roles_and_labels(self):
        net = rigprofile.load_net("single")
        self.assertEqual(net["nodes"]["clic"]["ens18"], "10.77.5.175/24")
        self.assertEqual(net["nodes"]["clic"]["ens19"], "192.168.88.22/24")        # owner 2026-11-12: cli2 is .21, the DUT's LAN is .1
        self.assertEqual(net["nodes"]["cliw"], net["nodes"]["clic"])               # the coordinator runs on clic
        self.assertEqual(net["nodes"]["hostc"]["ens18"], "10.77.5.162/24")
        self.assertEqual([rigprofile.label(n, "single") for n in ("hostc", "clic", "cliw")], ["hostc", "clic", "clic"])

    def test_hostc_is_the_main_rigs(self):
        main = rigprofile.load_net("")
        self.assertEqual(rigprofile.load_net("single")["nodes"]["hostc"], main["nodes"]["hostc"])
        self.assertEqual(rigprofile.load_net("single")["client_net"], main["client_net"])

    def test_the_lan_address_of_clic_is_in_the_duts_lan(self):
        cfg = rigcfg.single("hostc", MACS)
        self.assertTrue(suite_t.CLIC_LAN.startswith(cfg["lan"]["address"].rsplit(".", 1)[0] + "."))
        self.assertEqual(suite_t.DUT_LAN, cfg["lan"]["address"].split("/")[0])


class Wiring(unittest.TestCase):
    def test_phase_nodes_are_not_in_the_main_rig_workflow(self):
        self.assertEqual(suite.SINGLE_PHASE_NODES["T"], ["hostc", "clic"])
        self.assertNotIn("T", suite.PHASE_NODES)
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
        self.assertLess(names.index("serve"), names.index("api"))        # the listener is up before clic calls it
        self.assertLess(names.index("api"), names.index("audit"))        # the audit log is read after the calls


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
        self.assertEqual(self.wf["concurrency"]["group"], "rig-single")
        self.assertFalse(self.wf["concurrency"]["cancel-in-progress"])
        self.assertEqual(self.wf[True]["workflow_dispatch"]["inputs"]["suite"]["default"], "phases: T")
        self.assertEqual(ci_run.rig_groups("rig-single-suite.yml"), {"single", "rig"})  # hostc and cli2 are rig-2's

    def test_the_coordinator_is_on_clic_and_every_job_runs_the_profile(self):
        jobs = self.wf["jobs"]
        self.assertEqual(jobs["coord"]["runs-on"], "clic")
        self.assertEqual(jobs["stop"]["runs-on"], "clic")
        self.assertEqual(jobs["t-hostc"]["runs-on"], "hostc")
        self.assertEqual(jobs["t-clic"]["runs-on"], "clic")
        for name, job in jobs.items():
            self.assertEqual(job["steps"][-1]["env"]["DMZ_RIG_PROFILE"], "single", name)
            if name != "coord":
                self.assertIn("http://10.77.5.175:8081/dmzd.tgz", job["steps"][1]["run"], name)
        self.assertEqual(sorted(jobs["stop"]["needs"]), ["t-clean-clic", "t-clean-hostc"])
        self.assertNotIn("cliw", {j["runs-on"] for j in jobs.values()})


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
