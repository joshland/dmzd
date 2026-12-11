"""tests/rig/fed_stage.py and .forgejo/workflows/rig-fed-1a-stage.yml (docs/dev/FEDORA-PLAN.md work items 3 and 7): the document the node gets, the judges, and the
shape of the workflow (dispatch only, group fed, one node, no actions, every phase it names exists)."""
import json
import os
import re
import sys
import unittest

import yaml

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import fed_stage as F  # noqa: E402

WF = os.path.join(ROOT, ".forgejo", "workflows", "rig-fed-1a-stage.yml")
FACTS = {"macs": {"wan": "bc:24:11:87:f1:03", "lan": "bc:24:11:31:42:cf"}, "address": "10.77.9.172/24", "gateway": "10.77.9.1", "dns": ["10.77.9.1"]}


class Workflow(unittest.TestCase):
    def setUp(self):
        with open(WF) as fh:
            self.text = fh.read()
        self.d = yaml.safe_load(self.text)
        self.on = self.d.get("on", self.d.get(True))

    def test_dispatch_only_group_fed(self):
        self.assertEqual(list(self.on), ["workflow_dispatch"])
        self.assertEqual(self.d["concurrency"]["group"], "fed")
        self.assertFalse(self.d["concurrency"]["cancel-in-progress"])

    def test_only_rig_fed_1a_plain_steps(self):
        for name, job in self.d["jobs"].items():
            self.assertEqual(job["runs-on"], "rig-fed-1a", name)
            for st in job["steps"]:
                self.assertNotIn("uses", st, f"{name}: a node without a JavaScript runtime cannot run actions")
        for other in ("rig-fed-1b", "rig-fed-cli", "rig-fed-isp"):
            self.assertNotIn(other, self.text)

    def test_every_phase_it_runs_exists(self):
        named = set(re.findall(r"fed_stage\.py (\w+)", self.text))
        self.assertTrue(named <= set(F.PHASES), named)
        for p in ("probe", "proof", "stage1", "reboot", "post", "stage2"):
            self.assertIn(p, F.PHASES)

    def test_reboot_then_post_after_the_dying_job(self):
        jobs = self.d["jobs"]
        self.assertEqual(jobs["post"]["needs"], "reboot")
        self.assertIn("always()", jobs["post"]["if"])
        self.assertIn("!= 'reboot'", jobs["run"]["if"])

    def test_inputs_pass_ci_run_filters(self):
        sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
        import ci_run
        for k, v in {"phase": "stage2", "blocks": "time-dhcp-dns-routing", "wan_prefix": "24"}.items():
            ci_run.check_dispatch_args("rig-fed-1a-stage.yml", None, {k: v}, "master")
        self.assertEqual(ci_run.rig_groups("rig-fed-1a-stage.yml"), {"fed"})


class Judges(unittest.TestCase):
    def test_addr_and_gateway(self):
        ip = [{"addr_info": [{"family": "inet", "scope": "global", "local": "10.77.9.172", "prefixlen": 24}]}]
        self.assertEqual(F.addr_facts(ip), ("10.77.9.172", 24))
        self.assertIsNone(F.addr_facts([{"addr_info": [{"family": "inet", "scope": "host", "local": "127.0.0.1", "prefixlen": 8}]}]))
        self.assertEqual(F.default_gateway([{"dst": "default", "dev": "ens18", "gateway": "10.77.9.1"}]), "10.77.9.1")
        self.assertIsNone(F.default_gateway([{"dst": "default", "dev": "ens19", "gateway": "10.0.0.1"}]))

    def test_dns_servers(self):
        for text, rc, want in (("Link 2 (ens18): 10.77.9.1 10.77.9.2 fe80::1", "", ["10.77.9.1", "10.77.9.2"]),
                               ("", "nameserver 127.0.0.53\nnameserver 192.0.2.7\nnameserver 192.0.2.7", ["192.0.2.7"]),
                               ("Link 2 (ens18):", "nameserver 127.0.0.53", [])):
            self.assertEqual(F.dns_servers(text, rc), want)

    def test_wan_file_dns_is_what_the_owners_takeover_wrote(self):
        self.assertEqual(F.wan_file_dns("[Network]\nDHCP=no\nDNS=172.16.77.21 172.16.77.11\nDNS=fe80::1\n"), ["172.16.77.21", "172.16.77.11"])
        self.assertEqual(F.wan_file_dns(""), [])

    def test_doctor_defects(self):
        doc = json.dumps({"exit": 2, "findings": [{"check": "mtu.link ens18", "level": "defect", "alert": "AL-NET-1"}, {"check": "time.sync", "level": "ok"},
                                                    {"check": "boot", "level": "warn"}]})
        self.assertEqual(F.doctor_defects(doc), ([], ["mtu.link ens18 AL-NET-1"]))
        doc = json.dumps({"findings": [{"check": "time.sync", "level": "defect", "alert": "AL-TIME-1"}]})
        self.assertEqual(F.doctor_defects(doc), (["time.sync AL-TIME-1"], []))
        self.assertEqual(F.doctor_defects("junk")[0], ["doctor output is not JSON"])

    def test_host_check_rows(self):
        rows = F.host_check_rows("ok   operating system   Fedora Linux\nFIX  wg  not installed (dnf install wireguard-tools)\nnoise\n")
        self.assertEqual([s for s, _ in rows], ["ok", "FIX"])

    def test_deadman_never_matches_the_owners_wan_file(self):
        # FEDORA-PLAN 9.2: a file called *-dmz-* is deleted by dmzd's own rollback; the dead-man deletes the same names and must keep the owner's file
        self.assertNotIn("-dmz-", os.path.basename(F.WAN_FILE))
        script = F.deadman_script()
        self.assertIn("nft delete table inet dmz", script)
        self.assertIn("networkctl reconfigure ens18", script)
        self.assertIn(F.WAN_FILE, script)
        svc, tmr = F.deadman_units("2026-12-02 10:00:00")
        self.assertIn("Persistent=true", tmr)
        self.assertIn("OnCalendar=2026-12-02 10:00:00", tmr)
        self.assertIn(F.DEADMAN_SH, svc)


class Document(unittest.TestCase):
    def test_stage1_is_a_single_schema2_node_on_ens18_ens19(self):
        cfg = F.build_config(FACTS)
        self.assertEqual(cfg["schema_version"], 2)
        self.assertEqual((cfg["links"][0]["name"], cfg["wan"]["link"], cfg["lan"]["name"]), ("ens18", "ens18", "ens19"))        # no rename: the management NIC keeps its name
        self.assertEqual(cfg["links"][0]["mtu"], 1500)                                         # the hypervisor's 9100 would be a doctor defect (AL-NET-1)
        self.assertEqual(cfg["wan"]["address"], "10.77.9.172/24")
        self.assertIn("ssh", cfg["firewall"]["wan_to_local"])                                  # the management path is the WAN (R-CLI-52)
        for k in ("dhcp", "dns"):
            self.assertFalse(cfg["lan"][k]["enabled"], k)        # both default to on
        for k in ("routing", "dns"):
            self.assertNotIn(k, cfg)
        json.dumps(cfg)

    def test_one_feature_at_a_time(self):
        self.assertTrue(F.build_config(FACTS, ["dhcp"])["lan"]["dhcp"]["enabled"])
        c = F.build_config(FACTS, ["dhcp", "dns"])
        self.assertTrue(c["lan"]["dns"]["enabled"])
        self.assertEqual(c["dns"]["upstream"]["servers"], ["10.77.9.1"])
        r = F.build_config(FACTS, ["routing"])["routing"]
        self.assertEqual(r["bgp"]["neighbors"][0]["address"], "192.168.93.31")
        self.assertEqual(r["bgp"]["neighbors"][0]["source"], "ens19")

    def test_dns_block_is_forwarding_through_the_daemon_rdns31(self):
        """R-DNS-31 (Q-FED-3): the dns block applies through the daemon like the other features; no dnf pre-install, no render-only validation, no Knot check."""
        import inspect
        self.assertEqual(F.dns_forward_servers(FACTS), ["10.77.9.1"])
        self.assertEqual(F.dns_forward_servers({"dns": []}), ["9.9.9.9"])
        self.assertEqual(F.dns_forward_servers(FACTS), F.build_config(FACTS, ["dns"])["dns"]["upstream"]["servers"][:1])
        for name in ("BLOCK_PKGS", "BLOCK_VALIDATE", "render_validate"):
            self.assertFalse(hasattr(F, name), name)
        stage2 = inspect.getsource(F.phase_stage2)
        self.assertNotIn("dnf", stage2)
        self.assertNotIn("knot-resolver", stage2)
        dns = inspect.getsource(F.block_dns)
        for want in ("dnsdist --check-config", "dig", "DN.noknot", "DN.forwarders"):
            self.assertIn(want, dns)

    def test_the_document_validates_on_the_models_own_rules(self):
        # the same keys the rig suites use (tests/rig/rigcfg.py); a typo here would only show on the node
        import subprocess, tempfile
        dz = os.path.join(ROOT, "cmd", "dmzctl")
        self.assertTrue(os.path.isdir(dz))
        if not os.environ.get("FED_STAGE_GO"):
            self.skipTest("set FED_STAGE_GO=1 to run dmzctl validate on every stage document (needs go)")
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "dmzctl")
            subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, check=True)
            for feats in ([], ["dhcp"], ["dhcp", "dns"], ["dhcp", "dns", "routing"]):
                p = os.path.join(d, "g.yml")
                open(p, "w").write(json.dumps(F.build_config(FACTS, feats)))
                r = subprocess.run([exe, "-c", p, "validate", p], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{feats}: {r.stdout}{r.stderr}")


if __name__ == "__main__":
    unittest.main()


class CleanSlate(unittest.TestCase):
    """run 1275: the proof found an earlier stage's table, dmz network files and LAN address; it restores the pre-dmzd baseline first (the dead-man's
    script) and records that, and it runs nothing on a node that is already clean."""

    def setUp(self):
        self.saved = {k: getattr(F, k) for k in ("nft_dmz", "sh", "backup_state", "deadman_script")}
        self.saved_listdir, self.saved_sleep = os.listdir, F.time.sleep
        self.state = {"table": True, "files": ["10-dmz-lan.network", "10-fedora-wan.network"], "addr": "3: ens19 inet 192.168.93.1/24"}
        self.ran = []
        F.nft_dmz = lambda: (0 if self.state["table"] else 1, "")
        F.backup_state = lambda: None
        F.deadman_script = lambda: "#!/bin/sh\n"
        F.time.sleep = lambda s: None

        def sh(cmd, timeout=300, check=False, show=True):
            if cmd == [F.DEADMAN_SH]:
                self.ran.append("deadman")
                self.state.update(table=False, files=["10-fedora-wan.network"], addr="")
                return 0, ""
            if cmd[:2] == ["ip", "-4"]:
                return 0, self.state["addr"]
            return 0, ""
        F.sh = sh
        os.listdir = lambda d: list(self.state["files"])
        self.tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), f"fedclean-{os.getpid()}")
        self.saved_sh_path = F.DEADMAN_SH
        F.DEADMAN_SH = os.path.join(self.tmp, "deadman.sh")

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(F, k, v)
        os.listdir, F.time.sleep = self.saved_listdir, self.saved_sleep
        F.DEADMAN_SH = self.saved_sh_path
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_leftovers_are_removed_and_recorded(self):
        t = F.T("FD.PROOF")
        self.assertTrue(F.clean_slate(t))
        self.assertEqual(self.ran, ["deadman"])
        self.assertEqual(F.leftovers(), [])

    def test_a_clean_node_is_left_alone(self):
        self.state.update(table=False, files=["10-fedora-wan.network"], addr="")
        t = F.T("FD.PROOF")
        self.assertTrue(F.clean_slate(t))
        self.assertEqual(self.ran, [])

    def test_leftovers_that_stay_fail_the_step(self):
        F.sh = (lambda orig: (lambda cmd, timeout=300, check=False, show=True: (0, "") if cmd == [F.DEADMAN_SH] else orig(cmd, timeout, check, show)))(F.sh)
        t = F.T("FD.PROOF")
        self.assertFalse(F.clean_slate(t))


class SplitLayout(unittest.TestCase):
    """run 1280: after stage1's apply split gateway.yml (R-CFG-61), node.yml was in force and every stage2 block's gateway.yml was never read.
    write_config removes the split files so the next apply reads, and splits, the new document."""

    def test_write_config_removes_the_split_files(self):
        import tempfile
        d = tempfile.mkdtemp()
        saved = F.CONFIG, F.SPLIT_FILES
        try:
            F.CONFIG = os.path.join(d, "gateway.yml")
            F.SPLIT_FILES = (os.path.join(d, "node.yml"), os.path.join(d, "dmzd.yml"))
            for f in F.SPLIT_FILES:
                open(f, "w").write("schema_version: 2\n")
            F.write_config({"schema_version": 2, "hostname": "fed-1a"})
            self.assertFalse(any(os.path.exists(f) for f in F.SPLIT_FILES))
            self.assertEqual(json.load(open(F.CONFIG))["hostname"], "fed-1a")
        finally:
            F.CONFIG, F.SPLIT_FILES = saved
            import shutil
            shutil.rmtree(d, ignore_errors=True)


class SELinux(unittest.TestCase):
    RAW = (
        'type=AVC msg=audit(1765324800.123:901): avc:  denied  { read } for  pid=812 comm="bird" name="bird.conf" dev="vda3" ino=1234 '
        'scontext=system_u:system_r:bird_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=lnk_file permissive=1\n'
        'type=AVC msg=audit(1765324801.123:902): avc:  denied  { read } for  pid=815 comm="bird" name="bird.conf" dev="vda3" ino=1234 '
        'scontext=system_u:system_r:bird_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=lnk_file permissive=1\n'
        'type=AVC msg=audit(1765324802.123:903): avc:  denied  { write connectto } for  pid=900 comm="dmzd" path="/run/kea/kea4-ctrl-socket" '
        'scontext=system_u:system_r:unconfined_service_t:s0 tcontext=system_u:system_r:dhcpd_t:s0 tclass=unix_stream_socket permissive=1\n'
        'type=SYSCALL msg=audit(1765324802.123:903): arch=c000003e syscall=42 success=yes\n')

    def test_one_line_per_distinct_denial_most_frequent_first(self):
        rows = F.avc_summary(self.RAW)
        self.assertEqual(rows[0], (2, "bird_t -> etc_t lnk_file { read } comm=bird name=bird.conf"))
        self.assertEqual(rows[1], (1, "unconfined_service_t -> dhcpd_t unix_stream_socket { connectto write } comm=dmzd name=/run/kea/kea4-ctrl-socket"))
        self.assertEqual(len(rows), 2)

    def test_nothing_denied(self):
        self.assertEqual(F.avc_summary("<no matches>\n"), [])

    def test_only_dmzd_denials_are_judged(self):
        self.assertTrue(F.dmzd_related("dmzd_t -> etc_t file { write } comm=dmzd name=x"))
        self.assertTrue(F.dmzd_related("iptables_t -> dmzd_conf_t file { read } comm=nft name=nftables.nft"))
        self.assertTrue(F.dmzd_related("dhcpd_t -> etc_t file { read } comm=kea-dhcp4 name=kea-dhcp4.conf"))
        self.assertFalse(F.dmzd_related("setroubleshootd_t -> rpm_var_lib_t file { write } comm=rpm name=rpmdb.sqlite-wal"))
        self.assertFalse(F.dmzd_related("systemd_networkd_t -> cgroup_t file { write } comm=systemd-network name=memory.pressure"))


class ModuleDontaudit(unittest.TestCase):
    def test_a_denial_the_module_dontaudits_is_reported_apart(self):
        rules = F.module_dontaudits("dontaudit keepalived_t etc_t:dir write;\ndontaudit a_t b_t:file { read open };\nallow x_t y_t:dir write;\n")
        self.assertEqual(rules, {("keepalived_t", "etc_t", "dir"): {"write"}, ("a_t", "b_t", "file"): {"open", "read"}})
        self.assertTrue(F.dontaudited("keepalived_t -> etc_t dir { write } comm=keepalived name=iproute2", rules))
        self.assertFalse(F.dontaudited("keepalived_t -> etc_t dir { add_name write } comm=keepalived", rules))
        self.assertFalse(F.dontaudited("x_t -> y_t dir { write } comm=x", rules))

    def test_a_dontaudit_on_self_covers_the_source_type(self):
        # run 1573: `dontaudit ifconfig_t self:capability sys_module;` and the denial line "ifconfig_t -> ifconfig_t capability { sys_module }"
        rules = F.module_dontaudits("dontaudit ifconfig_t self:capability sys_module;\n")
        self.assertTrue(F.dontaudited("ifconfig_t -> ifconfig_t capability { sys_module } comm=ethtool", rules))
        self.assertFalse(F.dontaudited("dmzd_t -> ifconfig_t capability { sys_module } comm=ethtool", rules))

    def test_the_committed_module_parses(self):
        self.assertIn(("keepalived_t", "etc_t", "dir"), F.module_dontaudits(F.read(F.MODULE_TE)))
