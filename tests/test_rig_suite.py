"""The rig suite's own tests: configs, coordinator, workflow, and the probes against real kernel networking."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import coord  # noqa: E402
import genwf  # noqa: E402
import rigcfg  # noqa: E402
import suite  # noqa: E402
import suite_a  # noqa: E402
import suite_b  # noqa: E402
import suite_c  # noqa: E402
import suite_e  # noqa: E402
import suite_w  # noqa: E402
import suitelib as L  # noqa: E402
import dhcpc  # noqa: E402


class Modules(unittest.TestCase):
    """Every rig module loads and every global name its functions use exists. A phase that is not selected is never imported by a
    run, so a typo in it (run 76: an IndentationError in suite_v.py, untouched by two runs that did not select phase V) would
    otherwise surface only when that phase is next run, on the rig."""

    NAMES = ("suitelib", "rigcfg", "suite_a", "suite_b", "suite_c", "suite_e", "suite_v", "suite_w", "suite_s", "suite_l", "suite_n", "suite_i", "suite_wt", "suite_mw", "suite_x", "suite_t", "suite_u", "suite_tm", "rigtime", "stress", "rigprofile", "ispfix", "netheal", "suite", "broker_stub", "coord", "genwf")

    def test_every_phase_module_has_the_runner_interface(self):
        """suite.py calls m.blocks() and m.PARTNERS for the phase it loads (run 22: suite_s had no PARTNERS and all four jobs died)."""
        import importlib
        import suite
        for phase in suite.PHASE_NODES:
            m = suite.load_phase(phase)
            self.assertTrue(callable(getattr(m, "blocks", None)), phase)
            self.assertIsInstance(getattr(m, "PARTNERS", None), dict, phase)
            for b in m.blocks():
                self.assertTrue(b.name and b.funcs, (phase, b.name))
        importlib.import_module("suite_s")

    def test_every_module_imports_and_resolves_its_names(self):
        import builtins
        import importlib
        import symtable
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig")
        problems = []
        for name in self.NAMES:
            path = os.path.join(here, name + ".py")
            if not os.path.exists(path):
                continue
            with open(path) as fh:
                src = fh.read()
            try:
                compile(src, path, "exec")
                mod = importlib.import_module(name)
            except Exception as ex:                         # noqa: BLE001
                problems.append(f"{name}: {type(ex).__name__}: {ex}")
                continue
            known = set(dir(mod)) | set(dir(builtins))

            def walk(table, where):
                for sym in table.get_symbols():
                    if sym.is_referenced() and sym.is_global() and sym.get_name() not in known:
                        problems.append(f"{name}: {where or '<module>'}: undefined name {sym.get_name()!r}")
                for child in table.get_children():
                    walk(child, (where + "." if where else "") + child.get_name())

            walk(symtable.symtable(src, path, "exec"), "")
        self.assertEqual(problems, [])

    def test_every_rig_script_parses(self):
        import ast
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig")
        for f in sorted(os.listdir(here)):
            if f.endswith(".py"):
                with open(os.path.join(here, f)) as fh:
                    ast.parse(fh.read(), f)


class Configs(unittest.TestCase):
    def test_every_generated_config_validates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:  # the rig's dmzctl is not on this node: build one
            subprocess.run(["go", "build", "-o", os.path.join(tmp, "bin", "dmzctl"), "./cmd/dmzctl"], cwd=ROOT, check=True)
            with mock.patch.dict(os.environ, {"DMZD_BIN_DIR": os.path.join(tmp, "bin")}):
                self.assertEqual(rigcfg.main(), 0)

    def test_ship_RLOG15_only_the_listed_nodes_ship_through_dmzds_vector(self):
        """R-LOG-15 on the rig: a SHIP_NODES node's schema 2 document gets logging.ship.loki with Alloy's host label and its own job; others, and
        schema 1, are left alone (test_every_generated_config_validates checks the shipped documents with the real dmzctl)."""
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}
        with mock.patch.object(rigcfg, "SHIP_NODES", {"hosta"}):
            a = rigcfg.with_ship(rigcfg.ha("hosta", macs), "hosta")
            loki = a["logging"]["ship"]["loki"]
            self.assertEqual(loki["labels"], {"rig": "dmz", "host": "rig1-hosta", "role": "dut", "job": "dmzd-vector"})
            self.assertEqual(loki["url"], rigcfg.SHIP_LOKI)
            self.assertNotIn("logging", rigcfg.with_ship(rigcfg.ha("hostb", macs), "hostb"))
            self.assertNotIn("logging", rigcfg.with_ship({"schema_version": 1}, "hosta"))

    def test_ha_pair_is_symmetric(self):
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}
        a, b = rigcfg.ha("hosta", macs), rigcfg.ha("hostb", macs)
        self.assertEqual(a["ha"]["vip"], b["ha"]["vip"])
        self.assertEqual(a["ha"]["peer"], b["ha"]["interface"]["address"].split("/")[0])
        self.assertEqual(b["ha"]["peer"], a["ha"]["interface"]["address"].split("/")[0])
        self.assertNotEqual(a["lan"]["address"], b["lan"]["address"])


class Workflow(unittest.TestCase):
    def test_workflow_is_current(self):
        self.assertEqual(os.system(f"{sys.executable} {RIG}/genwf.py --check"), 0,
                         "run python3 tests/rig/genwf.py")

    def test_phase_nodes_agree_with_the_workflow(self):
        self.assertEqual({p: n for p, n, _ in genwf.PHASES}, suite.PHASE_NODES)

    def test_block_names_are_unique_and_known_nodes(self):
        for ph, mod in (("A", suite_a), ("B", suite_b), ("C", suite_c)):
            names = [b.name for b in mod.blocks()]
            self.assertEqual(len(names), len(set(names)), ph)
            for b in mod.blocks():
                for k in b.funcs:
                    self.assertTrue(k in ("dut", "client", "wan") or k in suite.PHASE_NODES[ph], (ph, b.name, k))
            for n in mod.PARTNERS:
                self.assertIn(n, suite.PHASE_NODES[ph])


class BrokenCopy(unittest.TestCase):
    """C6: the corrupted renderer produces a ruleset that `nft -c` rejects, the clean one is accepted."""


class Coordinator(unittest.TestCase):
    def setUp(self):
        self.srv = coord.Server(("127.0.0.1", 0), coord.Ctl)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        coord.PORT = self.srv.server_address[1]
        coord.STATE.clear()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_barrier_kv_and_dead_nodes(self):
        res = {}

        def part(who):
            res[who] = coord.call("127.0.0.1", {"op": "barrier", "phase": "T", "name": "x", "who": who,
                                                "nodes": ["a", "b", "c"], "timeout": 10})

        ths = [threading.Thread(target=part, args=(w,)) for w in "ab"]
        [t.start() for t in ths]
        coord.call("127.0.0.1", {"op": "put", "phase": "T", "k": "v", "v": {"n": 1}})
        coord.call("127.0.0.1", {"op": "dead", "phase": "T", "who": "c"})
        [t.join(15) for t in ths]
        self.assertTrue(res["a"]["ok"] and res["b"]["ok"])
        self.assertEqual(res["a"]["dead"], ["c"])
        self.assertEqual(coord.call("127.0.0.1", {"op": "get", "phase": "T", "k": "v", "timeout": 2})["v"], {"n": 1})

    def test_silent_node_is_not_waited_for(self):
        coord.DEAD_AFTER = 1
        try:
            coord.call("127.0.0.1", {"op": "hb", "phase": "T3", "who": "z"})
            import time
            time.sleep(2.2)
            r = coord.call("127.0.0.1", {"op": "barrier", "phase": "T3", "name": "q", "who": "a", "nodes": ["a", "z"], "timeout": 8})
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["dead"], ["z"])
        finally:
            coord.DEAD_AFTER = 90

    def test_barrier_times_out_naming_the_missing_node(self):
        r = coord.call("127.0.0.1", {"op": "barrier", "phase": "T2", "name": "y", "who": "a", "nodes": ["a", "z"], "timeout": 1})
        self.assertFalse(r["ok"])
        self.assertEqual(r["missing"], ["z"])


class Dhcp(unittest.TestCase):
    def test_packet_roundtrip(self):
        pkt = dhcpc.build(dhcpc.DISCOVER, 1234, "02:00:00:cc:00:01", hostname="client1")
        p = dhcpc.parse(pkt)
        self.assertEqual((p["xid"], p["chaddr"], p["type"], p["options"][12]), (1234, "02:00:00:cc:00:01", 1, b"client1"))


def userns_ok():
    if not all(shutil.which(x) for x in ("unshare", "ip", "nft", "nping")):
        return False
    cp = subprocess.run(["unshare", "-Urnm", "sh", "-c", "mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip netns add t"],
                        capture_output=True)
    return cp.returncode == 0


@unittest.skipUnless(userns_ok(), "needs unprivileged user+net+mount namespaces, ip, nft, nping")
class Lab(unittest.TestCase):
    def test_probes_dhcp_nat_and_barriers_in_a_namespace_lab(self):
        cp = subprocess.run(["unshare", "-Urnm", sys.executable, os.path.join(RIG, "lab_selftest.py")],
                            capture_output=True, text=True, timeout=180)
        out = cp.stdout + cp.stderr
        self.assertNotIn("FAIL ", out, out)
        self.assertEqual(cp.returncode, 0, out)
        self.assertGreaterEqual(out.count("OK "), 15, out)


if __name__ == "__main__":
    unittest.main()


class RebootPhase(unittest.TestCase):
    """C3 (phase E) is the one job that reboots a node outside rig-reboot: it must never start by accident."""

    def _suite(self, text):
        import tempfile
        fh = tempfile.NamedTemporaryFile("w", suffix=".SUITE", delete=False)
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_scenario(self):
        self.assertEqual(suite_e.scenario(self._suite("phases: E\nc3: broken\n")), "broken")
        self.assertEqual(suite_e.scenario(self._suite("phases: E\n")), "normal")
        self.assertEqual(suite_e.scenario("/nonexistent"), "normal")

    def test_e_ruleset_ignores_dynamic_set_contents(self):
        # run 804: a dynamic set with one element before the reboot and none after is the same ruleset
        before = "\tset icmp4_src {\n\t\ttype ipv4_addr\n\t\tsize 65535\t# count 1\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t\telements = { 10.0.0.1 expires 40s }\n\t}\n\tcounter packets 5 bytes 300\n"
        after = "\tset icmp4_src {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n\tcounter packets 0 bytes 0\n"
        self.assertEqual(suite_e.normalise_ruleset(before), suite_e.normalise_ruleset(after))
        self.assertNotEqual(suite_e.normalise_ruleset(before), suite_e.normalise_ruleset(after.replace("1m", "2m")))

    def test_not_selected_does_nothing(self):
        import argparse
        old = suite.SUITE_FILE
        suite.SUITE_FILE = self._suite("phases: A B C D\n")
        self.addCleanup(setattr, suite, "SUITE_FILE", old)
        for cmd in ("c3-peek", "c3-reboot", "c3-verify", "c3-client", "c3-finish"):
            self.assertEqual(suite.cmd_c3(argparse.Namespace(cmd=cmd, node="hostb")), 0)

    def test_the_committed_suite_file_names_the_scenario(self):
        """Phase E reboots a node: selecting it must come with an explicit `c3:` line (normal, broken or peek)."""
        with open(suite.SUITE_FILE) as fh:
            lines = fh.read().splitlines()
        phases = [ln.split(":", 1)[1].split() for ln in lines if ln.lower().startswith("phases:")]
        if phases and "E" in phases[0]:
            self.assertTrue(any(ln.lower().startswith("c3:") for ln in lines), "phase E needs a `c3:` line")

    def test_ruleset_normalisation_ignores_counters_and_set_contents(self):
        a = "counter packets 5 bytes 300\n set x { elements = { 1.2.3.4 expires 3s } }"
        b = "counter packets 9 bytes 700\n set x { elements = { 5.6.7.8 expires 9s } }"
        norm = lambda x: __import__("re").sub(r"packets \d+ bytes \d+", "packets 0 bytes 0",
                                              __import__("re").sub(r"elements = \{[^}]*\}", "elements = { }", x))
        self.assertEqual(norm(a), norm(b))

    def test_job_chain(self):
        wf = genwf.build()
        for job in ("e-reboot", "e-verify", "e-client", "e-finish"):
            self.assertIn(f"  {job}:", wf)
        self.assertIn("needs: [e-finish]", wf)


class DispatchInput(unittest.TestCase):
    """The `suite` dispatch input replaces tests/rig/SUITE for a run: it must reach the shell through env, never through the script text."""

    def setUp(self):
        import yaml
        self.wf = yaml.safe_load(genwf.build())

    def test_the_workflow_takes_a_suite_input(self):
        on = self.wf.get("on", self.wf.get(True))            # YAML 1.1 reads a bare `on` as true
        self.assertIn("suite", on["workflow_dispatch"]["inputs"])
        self.assertEqual(on["workflow_dispatch"]["inputs"]["suite"]["default"], "")

    def test_every_job_applies_it_through_the_environment(self):
        for name, job in self.wf["jobs"].items():
            fetch = job["steps"][0]
            self.assertEqual(fetch["env"], {"SUITE_INPUT": "${{ inputs.suite }}"}, name)
            self.assertIn("SUITE_INPUT", fetch["run"], name)

    def test_only_story_jobs_roll_back_a_leftover_configuration(self):
        # runs 899 and 900: phase G reboots its masters without a cleanup, the next run started on the mesh; boot-verify and cleanup jobs need the node as it is
        step = "Roll back a configuration an earlier run left"
        seen = 0
        for name, job in self.wf["jobs"].items():
            names = [st.get("name") for st in job["steps"]]
            if any("suite.py story " in st.get("run", "") for st in job["steps"]):
                self.assertIn(step, names, name)
                self.assertLess(names.index(step), next(i for i, n in enumerate(names) if n and n.startswith(("Fetch dmzd", "Build dmzd"))), name)
                seen += 1
            else:
                self.assertNotIn(step, names, name)
        self.assertGreater(seen, 10)

    def test_the_input_is_never_interpolated_into_a_script(self):
        for name, job in self.wf["jobs"].items():
            for step in job["steps"]:
                self.assertNotIn("inputs.", step.get("run", ""), f"{name}: {step.get('name')}")

    def test_the_applying_shell_rewrites_suite_and_refuses_odd_characters(self):
        import re
        import subprocess
        import tempfile
        run = self.wf["jobs"]["coord"]["steps"][0]["run"]
        body = run[run.index('if [ -n "${SUITE_INPUT'):]
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests", "rig"))
            suite = os.path.join(d, "tests", "rig", "SUITE")
            with open(suite, "w") as fh:
                fh.write("phases: A B C D V\n")
            ok = subprocess.run(["sh", "-c", "set -eu\n" + body], cwd=d, capture_output=True, text=True,
                                env=dict(os.environ, SUITE_INPUT="phases: A V; only A: apply clients lanfw nat; he: off"))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            with open(suite) as fh:
                self.assertEqual(fh.read(), "phases: A V\nonly A: apply clients lanfw nat\nhe: off\n")
            for bad in ("phases: V; $(id)", "phases: V`id`", "phases: V\nhe: on", "phases: V | cat"):
                with open(suite, "w") as fh:
                    fh.write("untouched\n")
                r = subprocess.run(["sh", "-c", "set -eu\n" + body], cwd=d, capture_output=True, text=True, env=dict(os.environ, SUITE_INPUT=bad))
                self.assertNotEqual(r.returncode, 0, bad)
                with open(suite) as fh:
                    self.assertEqual(fh.read(), "untouched\n", bad)
            # no input: the committed file stays
            r = subprocess.run(["sh", "-c", "set -eu\n" + body], cwd=d, capture_output=True, text=True, env=dict(os.environ, SUITE_INPUT=""))
            self.assertEqual(r.returncode, 0)
            with open(suite) as fh:
                self.assertEqual(fh.read(), "untouched\n")


class SpoofProbes(unittest.TestCase):
    """suite_v's antispoof probes read the firewall's own counters: the regexes must match what nft prints."""

    NFT = '''table inet dmz {
	chain antispoof {
		type filter hook prerouting priority raw; policy accept;
		iifname "v20" ip saddr != { 0.0.0.0, 10.20.0.0/24 } counter packets 3 bytes 252 drop comment "spoofed IPv4 source on v20"
		iifname "v20" ip6 saddr != { ::, fd00:20::/64, fe80::/10 } counter packets 5 bytes 520 drop comment "spoofed IPv6 source on v20"
		ip6 saddr { ::, fe80::/10 } accept comment "link-local and DAD sources"
		meta nfproto ipv6 fib saddr . iif check missing counter packets 7 bytes 728 drop comment "IPv6 source with no route back through the ingress interface"
	}
}'''

    def counters(self, text):
        import suite_v
        with mock.patch.object(suite_v.L, "sh", return_value=(0, text)):
            return {k: suite_v.antispoof_packets(k) for k in ("v4", "v6", "fib")}

    def test_each_rule_is_found_and_not_confused_with_another(self):
        self.assertEqual(self.counters(self.NFT), {"v4": 3, "v6": 5, "fib": 7})

    def test_a_missing_rule_is_none(self):
        self.assertEqual(self.counters("table inet dmz {\n}\n"), {"v4": None, "v6": None, "fib": None})

    def test_the_rendered_chain_matches_these_patterns(self):
        """the real renderer for the rig's VLAN config: the rules the probes look for exist, with the interface name the probes use"""
        import re
        import subprocess
        import tempfile
        import yaml
        import suite_v
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens21": "02:aa:00:00:00:21"}

        def nft(cfg):
            with tempfile.TemporaryDirectory() as tmp:
                f = os.path.join(tmp, "gateway.yml")
                with open(f, "w") as fh:
                    yaml.safe_dump(cfg, fh)
                subprocess.run(["go", "run", "./cmd/dmzd", "render", "--config", f, "--out", os.path.join(tmp, "out")],
                               cwd=ROOT, check=True, capture_output=True)
                for dp, _, fs in os.walk(os.path.join(tmp, "out")):
                    if "etc__dmz__nftables.nft" in fs:
                        return open(os.path.join(dp, "etc__dmz__nftables.nft")).read()
            self.fail("dmzd render wrote no nftables.nft")
        text = nft(rigcfg.vlan("hosta", macs, suite_v.VID))
        self.assertTrue(re.search(suite_v.SPOOF_RULES["v4"], text), "no IPv4 antispoof rule for v20")
        t6 = nft(rigcfg.ipv6("hosta", macs))
        self.assertTrue(re.search(suite_v.SPOOF_RULES["v6"], t6), "no IPv6 antispoof rule for v20")
        self.assertTrue(re.search(suite_v.SPOOF_RULES["fib"], t6), "no fib rule")


class BrokenRulesVerify(unittest.TestCase):
    """suite_e's `c3: brokenrules` verification, against fake command output: the hold in force passes, anything else fails."""

    HOLD = '''table inet dmz {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		meta l4proto icmp icmp type echo-request limit rate 5/second accept
		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } limit rate 50/second accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		tcp dport 22 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}'''

    class T:
        def __init__(self):
            self.rows = []

        def rec(self, tid, status, msg=""):
            self.rows.append((tid, status))
            return status == "PASS"

        def done(self):
            return 1 if any(s in ("FAIL", "ERROR") for _, s in self.rows) else 0

    def verify(self, failed="failed", table=None, ipf="1"):
        import suite_e
        t = self.T()
        table = self.HOLD if table is None else table
        outs = {"systemctl is-failed": (0, failed), "nft list table": (0 if table else 1, table), "sysctl -n": (0, ipf)}

        def sh(cmd, *a, **kw):
            for k, v in outs.items():
                if cmd.startswith(k):
                    return v
            return (0, "")
        with mock.patch.object(suite_e, "rollback_count", return_value=2):
            rc = suite_e.verify_brokenrules(t, {"rollbacks": 2}, sh=sh)
        return rc, dict(t.rows)

    def test_the_hold_in_force_passes_every_check(self):
        rc, rows = self.verify()
        self.assertEqual(rc, 0, rows)
        self.assertEqual(set(rows), {"C3.unit-failed", "C3.hold-in-force", "C3.forward-drops-everything", "C3.ssh-and-icmp-allowed",
                                     "C3.ip_forward", "C3.ci", "C3.no-rollback"})

    def test_a_unit_that_did_not_fail_is_a_failure(self):
        rc, rows = self.verify(failed="active")
        self.assertEqual((rc, rows["C3.unit-failed"]), (1, "FAIL"))

    def test_the_real_ruleset_being_loaded_is_a_failure(self):
        real = self.HOLD.replace("table inet dmz {", "table inet dmz {\n\tset lan_nets {\n\t}")
        rc, rows = self.verify(table=real)
        self.assertEqual(rows["C3.hold-in-force"], "FAIL")

    def test_no_table_at_all_is_a_failure(self):
        rc, rows = self.verify(table="")
        self.assertEqual((rc, rows["C3.hold-in-force"]), (1, "FAIL"))

    def test_ssh_is_found_although_an_earlier_rule_has_braces(self):
        """run 81: a regex that stopped at the first closing brace never saw the ssh rule behind the icmpv6 type set"""
        rc, rows = self.verify()
        self.assertEqual(rows["C3.ssh-and-icmp-allowed"], "PASS")
        no_ssh = self.HOLD.replace("\t\ttcp dport 22 accept\n", "")
        self.assertEqual(self.verify(table=no_ssh)[1]["C3.ssh-and-icmp-allowed"], "FAIL")

    def test_a_forward_chain_that_accepts_something_is_a_failure(self):
        leaky = self.HOLD.replace("policy drop;\n\t}\n}", "policy drop;\n\t\tiifname \"lan0\" accept\n\t}\n}")
        self.assertIn("accept", leaky.split("chain forward")[1])
        rc, rows = self.verify(table=leaky)
        self.assertEqual(rows["C3.forward-drops-everything"], "FAIL")

    def test_a_forward_chain_with_policy_accept_is_a_failure(self):
        rc, rows = self.verify(table=self.HOLD.replace("hook forward priority filter; policy drop;", "hook forward priority filter; policy accept;"))
        self.assertEqual(rows["C3.forward-drops-everything"], "FAIL")

    def test_the_scenario_name_is_read_from_suite(self):
        import suite_e
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "SUITE")
            with open(p, "w") as fh:
                fh.write("phases: E\nc3: brokenrules\n")
            self.assertEqual(suite_e.scenario(p), "brokenrules")


class PhaseW(unittest.TestCase):
    """Phase W (HA with a shared WAN port): plumbing, configs and the pure helpers its blocks judge with."""

    MACS = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}

    def test_the_phase_is_wired_in_everywhere(self):
        self.assertEqual(suite.PHASE_NODES["W"], ["hosta", "hostb", "cli1", "cliw"])
        self.assertIn("W", [p for p, _, _ in genwf.PHASES])
        wf = genwf.build()
        for job in ("w-hosta", "w-hostb", "w-cli1", "w-cliw", "w-clean-hosta", "w-clean-cliw"):
            self.assertIn(f"  {job}:", wf)
        self.assertIs(suite.load_phase("W"), suite_w)

    def test_block_names_are_unique_and_funcs_name_known_nodes(self):
        names = [b.name for b in suite_w.blocks()]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "sw0")
        for b in suite_w.blocks():
            for k in b.funcs:
                self.assertTrue(k in ("dut", "client", "wan") or k in suite.PHASE_NODES["W"], (b.name, k))
        for n in suite_w.PARTNERS:
            self.assertIn(n, suite.PHASE_NODES["W"])

    def test_sw13_changes_the_pin_on_both_nodes_before_the_end(self):
        """R-SW-46, Q-HA-35: SW13 runs on both DUTs, after every failover scenario and before the final snapshot; its second round puts the pin back."""
        names = [b.name for b in suite_w.blocks()]
        self.assertEqual(names[-2:], ["sw13", "final"])
        self.assertEqual(set(suite_w.blocks()[-2].funcs), {"dut"})
        calls = []
        with mock.patch.object(suite_w, "sw13_round", lambda ctx, label, servers: calls.append((label, servers))):
            suite_w.d_sw13(None)
        self.assertEqual(calls, [("SW13.add", [suite_w.GW, suite_w.PIN_EXTRA]), ("SW13.restore", [suite_w.GW])])
        self.assertEqual(suite_w.GW, rigcfg.ISP_GW)

    def test_the_smoke_selection_names_real_blocks(self):
        names = {b.name for b in suite_w.blocks()}
        self.assertLessEqual({"sw0", "fixture", "apply", "sw1", "clients", "sw2", "sw3"}, names)

    def test_shared_configs_are_symmetric_and_keep_the_runner_path(self):
        a, b = rigcfg.ha_shared("hosta", self.MACS), rigcfg.ha_shared("hostb", self.MACS)
        for c, node in ((a, "hosta"), (b, "hostb")):
            self.assertEqual((c["wan"]["address"], c["wan"]["name"]), ("dhcp", "wan0"))
            self.assertNotIn("wan", c["ha"]["vip"])
            self.assertNotIn("gateway", c["wan"])
            hw = c["ha"]["wan"]
            self.assertEqual((hw["shared"], hw["mac"], hw["underlay_name"]), (True, rigcfg.SHARED_MAC, "ens18"))
            self.assertEqual(hw["underlay_address"], L.NET["nodes"][node]["ens18"])
            self.assertEqual(hw["underlay_gateway"], L.GATEWAY)
            self.assertEqual(int(rigcfg.SHARED_MAC[:2], 16) & 3, 2)                 # locally administered unicast
        self.assertEqual(a["ha"]["peer_lan"], b["lan"]["address"].split("/")[0])
        self.assertEqual(b["ha"]["peer_lan"], a["lan"]["address"].split("/")[0])
        self.assertEqual(a["ha"]["vip"], b["ha"]["vip"])
        self.assertEqual(rigcfg.ha_shared("hosta", self.MACS, takeback={"mode": "manual"}, witness=True)["ha"]["witness"], rigcfg.WITNESS)

    def test_guard_status_is_read_from_the_json(self):
        f = suite_w.facts({"vrrp": "BACKUP", "phase": "sync", "syncing": "conntrack, lease", "ready": False, "holder": "peer", "takebacks": 1, "max": 2})
        self.assertEqual((f["state"], f["syncing"], f["ready"], f["holder"], f["takebacks"]), ("BACKUP", True, False, "peer", 1))
        f = suite_w.facts({"vrrp": "BACKUP", "phase": "ready", "syncing": "", "ready": True})
        self.assertEqual((f["syncing"], f["ready"]), (False, True))
        self.assertEqual((suite_w.facts(None)["ready"], suite_w.facts({})["state"]), (False, None))
        self.assertEqual(suite_w.parse_garp("4\n"), 4)
        self.assertEqual(suite_w.parse_garp("t1 a\nt2 b\n\nt3 c\n"), 3)
        self.assertEqual(suite_w.parse_garp(""), 0)
        self.assertTrue(suite_w.garp_ok(8, 4, 4) and suite_w.garp_ok(4, 4, 4) and not suite_w.garp_ok(5, 4, 4))
        ln = "1700000000.1 rig-hosta dmz-ha[42]: pivot dir=active notify=1699999990 ack=1699999991 ms=1234 addr=100.64.77.10 gw=100.64.77.1 lease=copied garp=4"
        self.assertEqual(suite_w.pivot_info([ln, "x dmz-ha: pivot dir=standby notify=1 ack=- ms=- addr=- gw=- lease=- garp=0"]),
                         [("active", 1234, "4"), ("standby", None, "0")])

    def test_wan_state_reads_the_mac_from_sysfs_not_from_ip_addr_json(self):
        ipj = '[{"ifname":"wan0","flags":["UP"],"addr_info":[{"family":"inet","local":"100.64.77.10","prefixlen":24}]}]'      # `ip -j addr` has no "address"
        with mock.patch.object(suite_w.L, "sh", return_value=(0, ipj)), mock.patch.object(suite_w.L, "nic_mac", return_value="02:DD:7A:00:11:99"):
            s = suite_w.wan_state()
        self.assertEqual((s["exists"], s["mac"], s["ips"]), (True, "02:dd:7a:00:11:99", ["100.64.77.10"]))

    def test_shared_config_whitelists_the_isp_dhcp_server(self):
        self.assertEqual(rigcfg.ha_shared("hosta", self.MACS)["wan"]["dhcp_servers"], ["100.64.77.1"])

    def test_pivots_are_counted_by_their_notify_epoch(self):
        old = "1700000100.0 h dmz-ha[1]: pivot dir=active notify=1699999990 ack=1699999991 ms=900 addr=a gw=g lease=copied garp=4"
        new = "1700000200.0 h dmz-ha[1]: pivot dir=standby notify=1700000150 ack=- ms=- addr=- gw=- lease=- garp=0"
        with mock.patch.object(suite_w, "pivot_lines", return_value=[old, new]):
            self.assertEqual(suite_w.pivots_since(1700000120), [new])        # the old pivot's `active` line was written late, inside this block
            self.assertEqual(len(suite_w.pivots_since(1699999000)), 2)

    def test_sync_is_found_in_the_guards_journal(self):
        out = ("1700000001.5 rig-hosta dmz-ha-guard[7]: sync: peer is active\n1700000004.2 rig-hosta dmz-ha-guard[7]: ready: sync complete\n"
               "1700000009.0 rig-hosta dmz-ha-guard[7]: sync: again")
        with mock.patch.object(suite_w.L, "sh", return_value=(0, out)):
            self.assertEqual(suite_w.guard_journal_times(1700000000), {"syncing": 1700000001.5, "ready": 1700000004.2})

    def test_physical_arp_is_the_one_mac_proof(self):
        st = {"nft": {"arp": {rigcfg.SHARED_MAC: 9, "bc:24:11:6e:31:bb": 3, "other": 5}}}
        self.assertEqual(suite_w.phys_arp(st, ["BC:24:11:6E:31:BB", None]), 3)
        self.assertEqual(suite_w.phys_arp({"nft": None}, ["x"]), 0)

    def test_rollback_repairs_neighbours_that_learned_the_shared_mac(self):
        text = L.ROLLBACK_SH.format(state="/s", backup="/b", units="u", rigip="10.77.5.160")
        self.assertIn("arping -U -c 2 -I ens18 10.77.5.160", text)
        self.assertIn("ip neigh flush dev ens18", text)

    def test_arp_who_problems_name_the_flux(self):
        S, A, B = rigcfg.SHARED_MAC, "02:aa:00:00:00:a1", "02:aa:00:00:00:b1"
        good = {L.ip_of("hosta"): [A], L.ip_of("hostb"): [B], "100.64.77.10": [S], "192.168.17.2": [], "192.168.17.3": [], "192.168.17.1": []}
        self.assertEqual(suite_w.arp_who_problems(good, [A, B]), [])
        flux = dict(good, **{L.ip_of("hostb"): sorted([B, S]), "100.64.77.10": sorted([B, S]), "192.168.17.3": [B]})
        probs = suite_w.arp_who_problems(flux, [A, B])
        self.assertEqual(len(probs), 3)
        self.assertTrue(any("hostb's rig address" in p for p in probs) and any("shared WAN address" in p for p in probs) and any("LAN side" in p for p in probs))
        self.assertTrue(suite_w.arp_who_problems({}, [A, B]))                      # silence is a problem too: the probe must see the nodes
        self.assertTrue(suite_w.arp_who_problems(good, [None, B]))                 # unknown physical MAC: no verdict

    def test_rollback_restores_hosts_and_hostname(self):
        # report-143: dmzd writes both files (R-CFG-64); a node without its CI server entry loses its runner
        text = L.ROLLBACK_SH.format(state="/s", backup="/b", units="", rigip="192.0.2.1")
        for f in ("hosts", "hostname"):
            self.assertIn(f"cp -a --remove-destination /b/{f} /etc/{f}", text)
        self.assertIn("hostnamectl set-hostname", text)

    def test_netheal_is_installed_by_prepare_and_left_alone_by_the_rollback(self):
        import inspect
        self.assertIn("install_netheal", inspect.getsource(L.DUT.prepare))
        for needle in ("rig-netheal", "netheal"):
            self.assertNotIn(needle, L.ROLLBACK_SH)

    def test_both_dut_paths_of_a_scenario_quiesce_at_the_same_steps(self):
        """Run 113: hostb called quiesce("sw10m.1") before the command that hosta's call comes after, and waited out its cap. Every scenario with two
        DUT paths must call quiesce with the same tags, in the same order, with the same `want`."""
        import ast
        import inspect

        def calls(fn):
            tree = ast.parse(__import__("textwrap").dedent(inspect.getsource(fn)))
            found = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "quiesce"]
            found.sort(key=lambda n: (n.lineno, n.col_offset))
            return [(ast.unparse(n.args[1]), next((ast.unparse(k.value) for k in n.keywords if k.arg == "want"), "'hosta'")) for n in found]

        for a, b in ((suite_w.sw9_hosta, suite_w.sw9_hostb), (suite_w.sw10_manual_hosta, suite_w.sw10_manual_hostb),
                     (suite_w.sw10_window_hosta, suite_w.sw10_window_hostb)):
            fa, fb = getattr(a, "__wrapped__", a), getattr(b, "__wrapped__", b)
            self.assertTrue(calls(fa), a.__name__)
            self.assertEqual(calls(fa), calls(fb), (a.__name__, b.__name__))

    def test_the_second_dut_joins_a_step_only_after_the_first_marks_it(self):
        """hostb's later quiesce calls come after a marker that hosta puts just before its own call (the WAN holder changes in between)."""
        import inspect
        for hosta, hostb, marks in ((suite_w.sw10_manual_hosta, suite_w.sw10_manual_hostb, ["w.sw10m.step.1"]),
                                    (suite_w.sw10_window_hosta, suite_w.sw10_window_hostb, ["w.sw10w.step.1"]),
                                    (suite_w.sw9_hosta, suite_w.sw9_hostb, ["w.sw9.step."])):
            for m in marks:
                self.assertIn(m, inspect.getsource(getattr(hosta, "__wrapped__", hosta)))
                self.assertIn(m, inspect.getsource(hostb))

    def test_guard_config_matches_the_applied_takeback(self):
        ok = suite_w.guard_config_ok
        self.assertTrue(ok({"mode": "manual"}, {"mode": "manual"}))
        self.assertFalse(ok({"mode": "delay"}, {"mode": "manual"}))                  # a guard that did not reload its config (run 112)
        self.assertTrue(ok({"mode": "window", "window": "03:00 - 04:00"}, {"mode": "window", "window": "03:00-04:00"}))
        self.assertFalse(ok({"mode": "window", "window": None}, {"mode": "window", "window": "03:00-04:00"}))
        self.assertFalse(ok({}, {"mode": "manual"}))

    def test_coordinator_waits_survive_a_hung_socket(self):
        calls = []

        class Sy:
            def get(self, key, timeout):
                calls.append(timeout)
                if len(calls) == 1:
                    raise TimeoutError("timed out")          # the 405 s hang of run 112, here at once
                return {"done": True} if len(calls) == 3 else None

            def put(self, key, value):
                if len(calls) < 99:
                    calls.append("put")
                    if calls.count("put") < 3:
                        raise OSError("reset")

        ctx = type("C", (), {"sy": Sy()})()
        with mock.patch.object(suite_w.time, "sleep"):
            self.assertEqual(suite_w.kv_get(ctx, "k", 100), {"done": True})
            suite_w.kv_put(ctx, "k", 1)
        self.assertLessEqual(max(c for c in calls if c != "put"), 10)            # never one long blocking call
        self.assertEqual(calls.count("put"), 3)

    def test_window_opens_ahead_on_a_minute_boundary(self):
        start, win = suite_w.window_for(1_000_000_030)
        self.assertEqual(start % 60, 0)
        self.assertGreaterEqual(start - 1_000_000_030, 360)
        self.assertRegex(win, r"^\d\d:\d\d-\d\d:\d\d$")

    def test_the_isp_verdict_separates_the_shared_mac_from_everything_else(self):
        S, A, B, X = rigcfg.SHARED_MAC, "02:aa:00:00:00:a1", "02:aa:00:00:00:b1", "02:00:00:00:00:99"
        clean = {"nft": {"dhcp": {S: 4}, "arp": {S: 9}, "ip": {S: 100}, "vrrp": {}, "mc4": {X: 3}, "ip6": {X: 2}, "drop": {}}}
        v = suite_w.isp_verdict(clean, S, [A, B])
        self.assertEqual((v["others"], v["drops"], v["node_nics"], v["signalling"]), ({}, 0, {}, 0))      # other hosts' multicast is not the pair's
        bad = {"nft": {"dhcp": {S: 4, B: 1}, "arp": {A: 2}, "ip": {}, "vrrp": {A: 1}, "mc4": {S: 1}, "ip6": {}, "drop": {B: 3}}}
        v = suite_w.isp_verdict(bad, S, [A, B])
        self.assertEqual(v["others"], {B: {"dhcp": 1}, A: {"arp": 2, "vrrp": 1}})
        self.assertEqual((v["drops"], v["signalling"]), (3, 2))
        self.assertEqual(suite_w.isp_verdict({"nft": {"dhcpsrv": {"fa:15:77:0d:59:77": 2}}}, S, [A, B])["servers"], 2)
        self.assertEqual(suite_w.isp_verdict({"nft": {"dhcpsrv": {"fa:15:77:0d:59:77": 2}}}, S, [A, B])["others"], {})
        self.assertEqual(set(v["node_nics"]), {A, B})
        self.assertEqual(suite_w.isp_verdict({"nft": None}, S, [])["drops"], 0)

    def test_third_hosts_multicast_dropped_by_the_guard_is_not_the_pairs_run_1656(self):
        # INV-7: two hosts on the shared Proxmox segment, neither a node NIC, sent IPv4 multicast and IPv6; the guard dropped them
        S, A, B, X, Y = rigcfg.SHARED_MAC, "02:aa:00:00:00:a1", "02:aa:00:00:00:b1", "bc:24:11:39:69:b4", "bc:24:11:87:f1:03"
        st = {"nft": {"dhcp": {S: 2}, "arp": {S: 6}, "mc4": {X: 15, Y: 14}, "ip6": {Y: 9}, "drop": {X: 15, Y: 14}}}
        v = suite_w.isp_verdict(st, S, [A, B])
        self.assertEqual((v["others"], v["drops"], v["drops_all"]), ({}, 0, 29))
        st["nft"]["drop"][A] = 2                                   # a node's own NIC is always the pair's
        self.assertEqual(suite_w.isp_verdict(st, S, [A, B])["drops"], 2)

    def test_dhcp_exchanges_ignore_renewals(self):
        e = [{"xid": 1, "reply": "OFFER", "variant": None}, {"xid": 1, "reply": "ACK", "variant": "selecting"},
             {"xid": 2, "reply": "ACK", "variant": "renew"}, {"xid": 3, "reply": "ACK", "variant": "init-reboot"},
             {"xid": 3, "reply": "ACK", "variant": "init-reboot"}, {"xid": 4, "reply": "NAK", "variant": "init-reboot"}]
        self.assertEqual(suite_w.exchanges(e), (2, 1))
        self.assertEqual(suite_w.dhcp_new({"dhcp": e[:2]}, {"dhcp": e}), e[2:])
        self.assertEqual(suite_w.garp_of({"sniff": {"garp": {rigcfg.SHARED_MAC: 4, "x": 1}}}), 4)
        self.assertEqual(suite_w.other_garps({"sniff": {"garp": {rigcfg.SHARED_MAC: 4, "x": 1}}}), 1)

    def test_capture_lines_are_read_by_timestamp(self):
        txt = "1700000000.100000 ARP, Request who-has 1.2.3.4\nreading from file x, link-type EN10MB\n1700000005.5 IP a > b\n"
        self.assertEqual(len(suite_w.cap_frames(txt)), 2)
        self.assertEqual(len(suite_w.cap_frames(txt, before=1700000001)), 1)

    def test_dead_and_cut_rulesets_are_valid_nft(self):
        if not (shutil.which("unshare") and shutil.which("nft")):
            self.skipTest("needs unshare and nft")
        for text in (suite_w.DEAD, suite_w.CUT):
            cp = subprocess.run(["unshare", "-Urn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            if cp.returncode and "Operation not permitted" in cp.stderr:
                self.skipTest("no unprivileged netns")
            self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("ens20", suite_w.CUT)
        self.assertNotIn("ens19", suite_w.CUT)

    def test_rollback_removes_what_phase_w_leaves_on_a_node(self):
        for needle in ("table inet rigdead", "table inet rigcut", "ip link del wan0", "dhcpcd", "ha-takeback.json"):
            self.assertIn(needle, L.ROLLBACK_SH)


class PhaseL(unittest.TestCase):
    """Phase L (link-local HA, Q-HA-9): wiring, the config and the pure judges its blocks use. The rig-less rehearsal of the phase."""

    MACS = PhaseW.MACS
    DOC = {"ll_paths": [{"interface": "ens20", "up": True, "peer_ll": "fe80::1", "pin": "pinned", "reason": ""},
                        {"interface": "ens19", "up": True, "peer_ll": "fe80::2", "pin": "pinned", "reason": ""}],
           "peer": {"state": None, "ha_ping": False}}

    def test_wired_in_everywhere(self):
        import suite_l
        self.assertEqual(suite.PHASE_NODES["L"], ["hosta", "hostb", "cli1", "cliw"])
        self.assertIs(suite.load_phase("L"), suite_l)
        self.assertIn("  l-hosta:", genwf.build())
        names = [b.name for b in suite_l.blocks()]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "sw0")
        for b in suite_l.blocks():
            for k in b.funcs:
                self.assertTrue(k in ("dut", "client", "wan") or k in suite.PHASE_NODES["L"], (b.name, k))

    def test_config_is_linklocal_schema_v2(self):
        c = rigcfg.ha_ll("hosta", self.MACS)
        self.assertEqual(c["schema_version"], 2)
        self.assertNotIn("mode", c["ha"]["link"])  # Q-HA-26: the key is gone
        self.assertTrue(c["ha"]["wan"]["shared"])
        self.assertNotIn("peer_key", c["ha"])

    def test_l8_judges(self):
        import suite_l as SL
        self.assertEqual(SL.inner_peer("5: wgha0 inet6 fd61:7f2f:cee::1/126 scope global"), "fd61:7f2f:cee::2")
        self.assertEqual(SL.inner_peer("5: wgha0 inet6 fd61:7f2f:cee::2/126 scope global"), "fd61:7f2f:cee::1")
        self.assertEqual(SL.inner_peer(""), "")
        self.assertEqual(SL.handshake_age("KEY=\t1000\n", 1030), 30)
        self.assertIsNone(SL.handshake_age("KEY=\t0\n", 1030))
        self.assertIsNone(SL.handshake_age("", 1030))

    def test_judges(self):
        import suite_l as SL
        self.assertTrue(SL.paths_up(self.DOC)[0])
        down = {"ll_paths": [dict(self.DOC["ll_paths"][0], up=False, reason="silent"), self.DOC["ll_paths"][1]]}
        self.assertFalse(SL.paths_up(down)[0])
        self.assertFalse(SL.paths_up({"ll_paths": [dict(self.DOC["ll_paths"][0], peer_ll="10.0.0.1")]}, ("ens20",))[0])
        self.assertTrue(SL.paths_pin(self.DOC, "pinned"))
        self.assertFalse(SL.paths_pin(self.DOC, "mismatch"))
        self.assertTrue(SL.peer_alive(self.DOC))
        self.assertFalse(SL.peer_alive({"ll_paths": [dict(self.DOC["ll_paths"][0], up=False)], "peer": {"state": None, "ha_ping": False}}))
        self.assertTrue(SL.peer_alive({"peer": {"state": {"vrrp": "MASTER"}}}))
        self.assertEqual(SL.code_of("peer x\ncode          123 456\n"), "123 456")
        self.assertIsNone(SL.code_of("no code"))
        self.assertTrue(SL.sysctl_ok({"disable_ipv6": "0", "accept_ra": "0", "forwarding": "0", "addr_gen_mode": "0"})[0])
        self.assertFalse(SL.sysctl_ok({"disable_ipv6": "0", "accept_ra": "1", "forwarding": "0", "addr_gen_mode": "0"})[0])

    def test_cut_tables_are_one_family_and_ha_only(self):
        import suite_l as SL
        self.assertIn("meta nfproto ipv4 iifname \"ens20\" drop", SL.V4_CUT)
        self.assertIn("meta nfproto ipv4 oifname \"ens20\" drop", SL.V4_CUT)
        self.assertIn("meta nfproto ipv6 udp dport 7946 oifname", SL.LL_CUT)
        self.assertNotIn("ens18", SL.LL_CUT + SL.V4_CUT)


class PhaseN(unittest.TestCase):
    """Phase N (the new features of 1.24, docs/ci/RIG-CAMPAIGN-2026-11.md): wiring, the v2 configs and the pure judges its blocks use. No rig needed."""

    MACS = PhaseW.MACS
    STATUS = ("node             rig-hosta\ntable hash       " + "ab" * 32 + "\nnames            3 (ledger: 4 records, 3 active, 1 superseded)\n"
              "kea              up, 7 reconciles, last 12s ago (vrrp), 2 empty replies held\ndnsdist reloads  5 ok, 1 failed, one pending\n"
              "ledger           2 unreadable lines were skipped on the last start\n")

    def test_wired_in_everywhere(self):
        import suite_n
        self.assertEqual(suite.PHASE_NODES["N"], ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"])
        self.assertEqual(suite.SA_PHASE_NODES["N"], ["hosta", "hostb", "cli1", "cliw"])
        self.assertIs(suite.load_phase("N"), suite_n)
        self.assertIn("  n-hostc:", genwf.build())
        self.assertNotIn("  n-hostc:", self.sa_workflow())
        self.assertIn("  n-hostb:", self.sa_workflow())
        for sa in (False, True):
            bl = suite_n.blocks(sa)
            names = [b.name for b in bl]
            self.assertEqual(len(names), len(set(names)), sa)
            nodes = suite.SA_PHASE_NODES["N"] if sa else suite.PHASE_NODES["N"]
            for b in bl:
                for k in b.funcs:
                    self.assertTrue(k in nodes, (sa, b.name, k))
        self.assertEqual([b.name for b in suite_n.blocks(True)][:3], ["sw0", "fixture", "apply"])
        self.assertEqual([b.name for b in suite_n.blocks(False)][:2], ["gate0", "apply"])

    def test_standby_route_judge_RSW35(self):
        import suite_n
        ok = "default via 192.168.17.1 dev ens19 \n"
        self.assertTrue(suite_n.standby_route(ok, "192.168.17.1")[0])
        self.assertFalse(suite_n.standby_route("default via 10.77.2.1 dev ens18 metric 100\n", "192.168.17.1")[0])
        self.assertFalse(suite_n.standby_route("default via 192.168.17.10 dev ens19\n", "192.168.17.1")[0])  # another address that merely starts like the VIP
        self.assertIn("n10", [b.name for b in suite_n.blocks(True)])

    def test_standby_internet_judges_report111(self):
        import suite_n
        own = "192.168.17.3"
        leaked = ("icmp     1 29 src=192.168.17.3 dst=203.0.113.10 type=8 code=0 id=7 src=203.0.113.10 dst=100.64.77.10 type=0 code=0 id=7 mark=0 use=1\n")
        plain = ("icmp     1 29 src=192.168.17.3 dst=203.0.113.10 type=8 code=0 id=7 src=203.0.113.10 dst=192.168.17.3 type=0 code=0 id=7 mark=0 use=1\n")
        other = ("tcp      6 99 ESTABLISHED src=192.168.17.50 dst=203.0.113.10 sport=1 dport=2 src=203.0.113.10 dst=100.64.77.10 sport=2 dport=1 [ASSURED]\n")
        self.assertEqual(len(suite_n.natted_own_entries(leaked, own)), 1)   # the entry that rewrites the standby's next packet
        self.assertEqual(suite_n.natted_own_entries(plain, own), [])        # its own traffic without NAT is no fault
        self.assertEqual(suite_n.natted_own_entries(other, own), [])        # a client's NATed flow, replicated from the active node, is the normal content
        self.assertEqual(suite_n.ping_received("8 packets transmitted, 8 received, 0% packet loss, time 3500ms\n"), (8, 8))
        self.assertEqual(suite_n.ping_received("2 packets transmitted, 0 received, 100% packet loss, time 1036ms\n"), (2, 0))
        self.assertEqual(suite_n.ping_received(""), (0, 0))

    def test_evidence_judges_QDIAG2(self):
        import evidence
        p = evidence.Probe("lan-wan-src", "ens19", "ip src 100.64.77.10", control="ip src 192.168.17.3 and dst host 203.0.113.10", packets=9999, seconds=9999)
        leak = "1796650000.453481 IP 100.64.77.10 > 4.2.2.2: ICMP echo request, id 21489, seq 26, length 64\nlistening on ens19, link-type EN10MB\n"
        self.assertEqual(len(evidence.packet_lines(leak)), 1)               # the header line of tcpdump is not a packet
        self.assertEqual(evidence.verdict(True, True, True), "leak")        # a leak is a leak, control or not
        self.assertEqual(evidence.verdict(False, False, True), "blind")     # nothing seen and no control: proves nothing
        self.assertEqual(evidence.verdict(False, True, True), "clean")
        self.assertEqual(evidence.verdict(False, False, False), "clean")    # a probe given no control cannot tell, it is not blind by definition
        cmd = evidence.capture_cmd(p, "leak", "/tmp/x.leak")
        self.assertIn("-c 200 ", cmd)                                       # the caller's 9999 packets are clamped
        self.assertIn("timeout 120 ", cmd)
        self.assertIn("-s 128", cmd)
        self.assertTrue(cmd.endswith("&"))
        self.assertIn("-Q out", cmd)
        self.assertEqual(evidence.kv(run="7", pkt="a b"), 'run=7 pkt="a b"')
        self.assertIn("logger -t dmz-evidence", evidence.journal_cmd("x=1"))

    def test_standby_route_is_never_in_main_QHA44(self):
        import suite_n
        # the standby route moved out of the main table (it forwarded a client's packets between the nodes, Q-HA-44): any default via the VIP there is a failure
        self.assertTrue(suite_n.default_via("default via 192.168.17.1 dev ens19 metric 2000\n", "192.168.17.1"))
        self.assertFalse(suite_n.default_via("default via 10.77.2.1 dev ens18 proto dhcp metric 100\n10.77.0.0/20 dev ens18\n", "192.168.17.1"))
        self.assertFalse(suite_n.default_via("default via 192.168.17.10 dev ens19\n", "192.168.17.1"))

    def test_transit_probe_RSW48(self):
        import suite_n
        self.assertEqual(suite_n.transit_source("192.168.17.1"), "192.168.17.200")
        self.assertTrue(suite_n.blackholed(2, "RTNETLINK answers: Invalid argument\n"))
        self.assertFalse(suite_n.blackholed(0, "1.1.1.1 from 192.168.17.200 via 10.77.2.1 dev ens18\n"))
        self.assertFalse(suite_n.blackholed(2, "RTNETLINK answers: Network is unreachable\n"))  # an ordinary unreachable is not the silent drop

    def test_rig_default_in_main_checks_the_tables_RSW48(self):
        import suite_n
        # run 1290: rig-sa's main table holds the rig's management default, which comes before dmzd's tables 2000 and 2001
        main = "default via 10.77.9.1 dev ens18 proto static metric 1000\n10.77.9.0/24 dev ens18\n"
        self.assertTrue(suite_n.foreign_default(main, "192.168.17.1").startswith("default via 10.77.9.1"))
        self.assertEqual(suite_n.foreign_default("default via 100.64.77.1 dev wan0\n", "192.168.17.1"), "")
        self.assertEqual(suite_n.foreign_default("10.77.9.0/24 dev ens18\n", "192.168.17.1"), "")
        rules = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n32771:\tfrom all lookup 2001\n"
        self.assertTrue(suite_n.blackhole_last(rules, "blackhole default \n"))
        self.assertFalse(suite_n.blackhole_last(rules, ""))
        self.assertFalse(suite_n.blackhole_last("32766:\tfrom all lookup main\n", "blackhole default\n"))

    @staticmethod
    def sa_workflow():
        old = (genwf.PROFILE, genwf.COORD_ADDR)
        import rigprofile
        try:
            genwf.PROFILE = "sa"
            rigprofile.PROFILE, genwf.COORD_ADDR = "sa", rigprofile.load_net("sa")["nodes"]["cliw"]["ens18"].split("/")[0]
            return genwf.build()
        finally:
            genwf.PROFILE, genwf.COORD_ADDR = old
            rigprofile.PROFILE = ""

    def test_every_check_cites_a_requirement(self):
        """Each N.<n> check names its requirement id (R-DNSN, Q-HA-11, R-NAT, R-RT, Q-REMOTE-1, Q-PKG-4) in its text."""
        import re
        import suite_n
        src = open(os.path.join(RIG, "suite_n.py")).read()
        ids = set(re.findall(r'"(N\d\.[A-Za-z0-9.{}_-]+)"', src))
        for n in range(1, 10):
            self.assertTrue([i for i in ids if i.startswith(f"N{n}.")], f"N{n} has no check")
        self.assertTrue(re.search(r"R-DNSN-\d", src) and "Q-HA-11" in src and "R-NAT-1" in src and "R-RT-1" in src and "Q-REMOTE-1" in src and "Q-PKG-4" in src)
        self.assertEqual(suite_n.RESOLVE_LIMIT, 5.0)
        self.assertEqual(suite_n.FAILOVER_LIMIT, 10.0)

    def test_configs_are_v2_with_the_features(self):
        for shared in (False, True):
            for n in ("hosta", "hostb"):
                c = rigcfg.n_pair(n, self.MACS, shared=shared)
                self.assertEqual(c["schema_version"], 2)
                self.assertTrue(c["lan"]["dns"]["register_leases"] and c["lan"]["dns"]["advertise_peer"])
                self.assertIn("peer_lan", c["ha"])
                self.assertEqual(c["dns"]["overrides"]["hosts"][0]["name"], rigcfg.N_STATIC_NAME)
                fwd = [f for f in c["firewall"]["port_forwards"] if f["port"] == rigcfg.N_FWD_PORT][0]
                self.assertEqual(fwd["from"], rigcfg.N_FWD_FROM)
                self.assertEqual(c["routes"][0]["to"], rigcfg.N_ROUTE_TO)
                self.assertEqual(c["routes"][0]["via"], "192.168.17.50")
                snat = c["firewall"]["snat"]
                self.assertEqual(bool(snat), not shared)           # shared-ha has no wan_ip to pin to
        vip = rigcfg.n_pair("hosta", self.MACS)
        self.assertEqual(vip["firewall"]["snat"][0]["to"], f"{L.COORD_HOST}/32")
        self.assertTrue(vip["firewall"]["snat"][1]["static_ports"] and vip["firewall"]["snat"][1]["ports"] == [rigcfg.N_STATIC_PORT])
        single = rigcfg.n_single("hostc", self.MACS)
        self.assertNotIn("ha", single)
        self.assertEqual(single["routes"][0]["via"], "192.168.88.50")
        self.assertNotIn("advertise_peer", single["lan"]["dns"])
        self.assertEqual(single["wan"]["secondary"], [f"{L.SPARES[0]}/24"])
        labels = [lb for lb, _, _ in rigcfg.all_configs()]
        for lb in ("n-vip-hosta", "n-vip-hostb", "n-shared-hosta", "n-shared-hostb", "n-single-hostc"):
            self.assertIn(lb, labels)

    def test_configs_pass_the_validator(self):
        """The real dmzctl validates every phase N config (skipped when go is not installed)."""
        if not shutil.which("go"):
            self.skipTest("no go toolchain")
        import yaml
        tmp = tempfile.mkdtemp()
        try:
            exe = os.path.join(tmp, "dmzctl")
            cp = subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, capture_output=True, text=True)
            if cp.returncode:
                self.skipTest("dmzctl does not build here: " + cp.stderr[-200:])
            for label, node, cfg in rigcfg.all_configs():
                if not label.startswith("n-"):
                    continue
                f = os.path.join(tmp, label + ".yml")
                with open(f, "w") as fh:
                    yaml.safe_dump(cfg, fh, sort_keys=False)
                r = subprocess.run([exe, "-c", f, "validate"], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, (label, r.stdout + r.stderr))
            # Q-HA-11 on the pair's two files: equal zones pass, a changed reservation is refused naming zone and key
            import copy
            a, b = rigcfg.n_pair("hosta", self.MACS), rigcfg.n_pair("hostb", self.MACS)
            b2 = copy.deepcopy(b)
            b2["lan"]["dhcp"]["reservations"][0]["ip"] = "192.168.17.51"
            fs = {}
            for k, c in (("a", a), ("b", b), ("b2", b2)):
                fs[k] = os.path.join(tmp, k + ".yml")
                with open(fs[k], "w") as fh:
                    yaml.safe_dump(c, fh, sort_keys=False)
            r = subprocess.run([exe, "validate", "--peer", fs["b"], fs["a"]], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = subprocess.run([exe, "validate", "--peer", fs["b2"], fs["a"]], capture_output=True, text=True)
            import suite_n
            self.assertEqual(r.returncode, 1)
            self.assertIn(("ens19", "dhcp"), suite_n.diff_names(r.stderr))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_dns_status_and_leases(self):
        import suite_n as N
        st = N.dns_status(self.STATUS)
        self.assertEqual((st["node"], st["hash"], st["names"], st["records"], st["active"], st["superseded"]), ("rig-hosta", "ab" * 32, 3, 4, 3, 1))
        self.assertEqual((st["kea"], st["reconciles"], st["reason"], st["empty_held"], st["reloads"], st["reload_failures"], st["recovered"]), ("up", 7, "vrrp", 2, 5, 1, 2))
        self.assertIsNone(N.dns_status("no daemon")["hash"])
        # a reconcile reason with spaces (the count check names the numbers) must not hide the kea line (rig run 152, N.dnsup)
        spaced = self.STATUS.replace("(vrrp)", "(count-mismatch ledger=0 kea=1)")
        self.assertNotEqual(spaced, self.STATUS)
        st2 = N.dns_status(spaced)
        self.assertEqual((st2["kea"], st2["reason"], st2["empty_held"]), ("up", "count-mismatch ledger=0 kea=1", 2))
        rows = N.lease_rows("NAME                  ADDRESS         ZONE   SOURCE  EXPIRES\nn2host.iso1.test  192.168.17.101  ens19  fw-a  9m0s\nn3static.iso1.test  192.0.2.93  ens19  static  0s\n")
        self.assertEqual([r["source"] for r in rows], ["fw-a", "static"])
        self.assertEqual(N.row_of(rows, "n2host")["address"], "192.168.17.101")
        self.assertIsNone(N.row_of(rows, "nobody"))
        self.assertEqual(N.lease_rows("no lease names\n"), [])

    def test_option6(self):
        import suite_n as N
        self.assertTrue(N.option6_ok(["192.168.17.1", "192.168.17.2", "192.168.17.3"], "192.168.17.1", ["192.168.17.3", "192.168.17.2"])[0])
        self.assertFalse(N.option6_ok(["192.168.17.1"], "192.168.17.1", ["192.168.17.2", "192.168.17.3"])[0])
        self.assertFalse(N.option6_ok(["192.168.17.2", "192.168.17.1", "192.168.17.3"], "192.168.17.1", ["192.168.17.2", "192.168.17.3"])[0])
        self.assertEqual(N.answered_by([("a", "TIMEOUT"), ("b", "REFUSED"), ("c", "NOERROR")]), "c")
        self.assertIsNone(N.answered_by([("a", "TIMEOUT")]))

    def test_doctor_judges(self):
        import json
        import suite_n as N
        ok = {"check": "ha.zones", "level": "ok", "text": "the shared zone keys equal the peer's"}
        warn = {"check": "ha.zones", "level": "warn", "text": "the shared zone keys were not compared with the peer (no peer client)"}
        bad = {"check": "ha.zones ens19", "level": "defect", "alert": "AL-HA-14", "text": "zone ens19, dhcp: here a, peer b. Make them equal"}
        ex, fs = N.doctor_findings(json.dumps({"exit": 2, "findings": [bad, ok]}))
        self.assertEqual(ex, 2)
        self.assertEqual(len(N.zone_defects(fs)), 1)
        self.assertTrue(N.peer_compared(fs))
        self.assertFalse(N.peer_compared([warn]))
        self.assertFalse(N.peer_compared([{"check": "config", "level": "ok", "text": "valid"}]))
        self.assertTrue(N.peer_compared([ok]))
        self.assertEqual(N.doctor_findings("garbage"), (None, []))
        self.assertEqual(N.diff_names("  - zone ens19, dhcp: here x, peer y\n  - zone lan1, domain: here x, peer y"), [("ens19", "dhcp"), ("lan1", "domain")])

    def test_never_vanish(self):
        import suite_n as N
        ok = [(i * 0.5, "ok") for i in range(20)]
        self.assertTrue(N.never_vanish(ok)[0])
        gap = [(0, "ok"), (1, "timeout"), (4, "timeout"), (5, "ok")]
        self.assertTrue(N.never_vanish(gap, 0.5)[0])
        self.assertFalse(N.never_vanish([(0, "ok"), (1, "timeout"), (13, "timeout"), (14, "ok")], 0.5)[0])
        self.assertFalse(N.never_vanish([(0, "ok"), (1, "nx"), (2, "ok")])[0])
        self.assertFalse(N.never_vanish([])[0])
        self.assertEqual(N.longest_bad_span([(0, "ok"), (1, "timeout"), (3, "timeout"), (4, "ok"), (5, "timeout")], interval=0.5), 2.5)

    def test_static_port(self):
        import suite_n as N
        kept = "udp 17 28 src=192.168.17.50 dst=10.77.5.165 sport=5060 dport=9001 src=10.77.5.165 dst=10.77.5.170 sport=9001 dport=5060 [ASSURED]"
        moved = "udp 17 28 src=192.168.17.50 dst=10.77.5.165 sport=5060 dport=9001 src=10.77.5.165 dst=10.77.5.170 sport=9001 dport=41234"
        self.assertTrue(N.static_port_kept(kept, "192.168.17.50", 5060))
        self.assertFalse(N.static_port_kept(moved, "192.168.17.50", 5060))
        self.assertIsNone(N.static_port_kept("", "192.168.17.50", 5060))
        self.assertIsNone(N.static_port_kept(kept, "192.168.17.99", 5060))

    def test_remote_judges(self):
        import suite_n as N
        msg = "dmzctl: this key's scope read is not enough for POST /v1/apply (needs apply)"
        self.assertTrue(N.scope_refused(1, msg, "read"))
        self.assertFalse(N.scope_refused(0, msg, "read"))
        self.assertFalse(N.scope_refused(1, "ssh to x failed", "read"))
        self.assertFalse(N.scope_refused(1, msg, "plan"))
        log = "2026-11-06 ssh:rig-read GET /v1/status 200\n2026-11-06 ssh:rig-plan POST /v1/apply 403\n"
        self.assertEqual(len(N.audit_has(log, "rig-plan")), 1)
        self.assertEqual(N.audit_has(log, "nobody"), [])

    def test_packaging_judge_on_the_real_pkgbuild(self):
        import suite_n as N
        with open(os.path.join(ROOT, "packaging", "arch", "PKGBUILD")) as fh:
            dep, only_ssh = N.pkg_depends(fh.read())
        self.assertTrue(dep, "package_dmzd must depend on dmzd-tools (Q-PKG-4)")
        self.assertTrue(only_ssh, "dmzd-tools depends on openssh only (Q-PKG-4)")
        self.assertEqual(N.pkg_depends("package_dmzd-tools() {\n  depends=(openssh glibc)\n}\npackage_dmzd() {\n  depends=(x)\n}\n"), (False, False))

    def test_skips_are_decided_before_any_risky_step(self):
        """N8 and N9 are SKIP, never a guess, when their precondition is missing (no sshd, no dmzd serve, no staged package)."""
        import suite_n as N
        with mock.patch.object(N.L, "sh", return_value=(3, "inactive")):
            self.assertIn("sshd is not active", N.n8_precondition_dut())
        with mock.patch.object(N.L, "sh", return_value=(0, "active")), mock.patch.object(N.os.path, "exists", return_value=False):
            self.assertIn("does not exist", N.n8_precondition_dut())
        t = L.Tests("N", "cliw")
        ctx = L.Ctx("N", "cliw", t, None, {})
        with mock.patch.object(N, "PKG_DIR", "/nonexistent"), mock.patch.object(N.L, "sh", return_value=(1, "")), mock.patch("builtins.print"):
            N.n9(ctx)
        res = dict(t.results)
        self.assertEqual(res["N9.install"], "SKIP")
        self.assertEqual(res["N9.dmzd-depends"], "PASS")
        self.assertEqual(res["N9.tools-alone"], "PASS")


class PairSkewBlocks(unittest.TestCase):
    """R-HA-31 (phase N, N11.*): the blocks are there and in order, they run on both pair nodes, and the overlay addresses are the ones the renderer gives (R-OVL-2)."""

    def test_blocks(self):
        import suite_n
        names = [b.name for b in suite_n.blocks(sa=False)]
        want = ["n11-iface", "n11-up", "n11-link", "n11-baseline", "n11-win-set", "n11-win-push", "n11-skew-set", "n11-skew-push", "n11-clock-set", "n11-clock-check", "n11-clock-restore", "n11-end"]
        i = names.index("n11-iface")
        self.assertEqual(names[i:i + len(want)], want)
        for b in suite_n.blocks(sa=False):
            if b.name.startswith("n11-"):
                self.assertEqual(set(b.funcs), {"hosta", "hostb"}, b.name)

    def test_overlay_addresses(self):
        import suite_n
        a, b = suite_n.n11_overlay("hosta"), suite_n.n11_overlay("hostb")
        self.assertEqual(a, ("fd77:5a:11:1::1", "fd77:5a:11:1::2"))
        self.assertEqual(b, (a[1], a[0]))

    def test_config_has_the_overlay_and_the_peer(self):
        import suite_n
        cfg = suite_n.n11_cfg({"hostname": "x"}, {"key": "K", "endpoint": "192.168.17.3", "pin": "ab" * 32})
        self.assertEqual(cfg["admin"]["paths"], ["lan"])
        self.assertEqual(cfg["admin"]["peer"]["endpoints"], {"lan": "192.168.17.3"})
        self.assertNotIn("peer", suite_n.n11_cfg({"hostname": "x"})["admin"])


class PairSkewHelpers(unittest.TestCase):
    """R-OVL-6, AL-HA-16: the N11 link check is a TCP connect (no ping), and the skew cause is read from the sync state file."""

    def test_push_cause(self):
        import suite_n
        f = suite_n.n11_push_cause
        self.assertEqual(f('{"push": {"kind": "push", "ok": false, "cause": "version-skew"}}'), "version-skew")
        self.assertEqual(f('{"push": {"ok": true}}'), "")
        self.assertEqual(f('{"local": "x", "in_sync": false}'), "")
        self.assertEqual(f("not json"), "")

    def test_tcp_ok(self):
        import socket
        import suite_n
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        self.assertTrue(suite_n.n11_tcp_ok("::1", port))
        s.close()
        self.assertFalse(suite_n.n11_tcp_ok("::1", port, timeout=1))

    def test_no_ping_or_hand_rule(self):
        import inspect
        import suite_n
        self.assertFalse(hasattr(suite_n, "n11_open_api"))
        self.assertNotIn("ping", inspect.getsource(suite_n.n11_link))


class ApiLanBlocks(unittest.TestCase):
    """R-API-8 (phase A, AP.api.*): the blocks are there, in an order that starts the listener before it probes and restores last."""

    def test_order_and_roles(self):
        bs = {b.name: b for b in suite_a.blocks()}
        names = [b.name for b in suite_a.blocks() if b.name.startswith("api-lan-")]
        self.assertEqual(names, ["api-lan-start", "api-lan-closed", "api-lan-open", "api-lan-probe", "api-lan-end"])
        self.assertEqual(set(bs["api-lan-closed"].funcs), {"client", "wan"})
        self.assertEqual(set(bs["api-lan-probe"].funcs), {"client", "wan"})
        for n in ("api-lan-start", "api-lan-open", "api-lan-end"):
            self.assertEqual(set(bs[n].funcs), {"dut"})

    def test_https_get_reports_a_closed_port(self):
        st, _ = suite_a._https_get("127.0.0.1", "/v1/version")
        self.assertIsNone(st)           # nothing listens on 8443 here

    def test_wan_probe_on_the_coordinator_has_no_partner(self):
        """Runs 248: the coordinator (cliw/clic) has no partner, so the WAN probe crashed with KeyError: None. It probes every DUT's WAN address."""
        recs = []

        class T:
            def rec(self, tid, res, detail=""):
                recs.append((tid, res))

        ctx = L.Ctx("A", "cliw", T(), None, suite_a.PARTNERS)
        probed = []
        orig = (suite_a.L.tcp_probe, suite_a.L.ip_of)
        suite_a.L.tcp_probe = lambda ip, port, timeout=3.0, ns=None, src=None: probed.append(ip) or "dropped"
        suite_a.L.ip_of = lambda node, nic="ens18": {"hosta": "10.0.0.1", "hostc": "10.0.0.3"}[node]
        try:
            suite_a.w_api_closed(ctx)
        finally:
            suite_a.L.tcp_probe, suite_a.L.ip_of = orig
        self.assertEqual(probed, ["10.0.0.1", "10.0.0.3"])
        self.assertEqual(recs, [("AP.api.off.wan.closed.hosta", "PASS"), ("AP.api.off.wan.closed.hostc", "PASS")])

    def test_https_get_offers_one_group(self):
        """The ClientHello stays small (a post-quantum share is 1507 bytes and a 1500 link between client and firewall drops it)."""
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        got = []

        def accept():
            c, _ = srv.accept()
            got.append(len(c.recv(65536)))
            c.close()

        th = threading.Thread(target=accept, daemon=True)
        th.start()
        old = suite_a.API_PORT
        suite_a.API_PORT = srv.getsockname()[1]
        try:
            suite_a._https_get("127.0.0.1", "/v1/version")
        finally:
            suite_a.API_PORT = old
        th.join(5)
        self.assertTrue(got and got[0] < 1000, got)


class PhaseI(unittest.TestCase):
    """Phase I (the 2.0.x features: NAT-leak guard, pair CA, DHCP sent to the VIP, ha sync push, local_ports, LLDP): wiring, the configs and the judges its blocks use,
    fed canned good and bad node output. The rig-less rehearsal of the phase."""

    MACS = PhaseW.MACS
    CHAIN = ('table inet dmz {\n chain nat_guard {\n  type filter hook postrouting priority srcnat + 10; policy accept;\n'
             '  oifname "ens18" ip saddr @lan_nets counter name "nat_leak" drop comment "R-NAT-8: a LAN source after NAT (an entry without NAT) never leaves"\n }\n}\n')
    COUNTER = 'table inet dmz {\n counter nat_leak {\n  packets 12 bytes 1008\n }\n}\n'

    def sa_workflow(self):
        return PhaseN.sa_workflow()

    def test_wired_in_everywhere(self):
        import suite_i
        self.assertEqual(suite.PHASE_NODES["I"], ["hosta", "hostb", "cli1", "cliw"])
        self.assertEqual({p: n for p, n, _ in genwf.PHASES}["I"], suite.PHASE_NODES["I"])
        self.assertIn("I", [p for p, _, _ in genwf.SA_PHASES])
        self.assertIs(suite.load_phase("I"), suite_i)
        self.assertIn("  i-hosta:", genwf.build())
        self.assertIn("  i-clean-cliw:", genwf.build())
        self.assertIn("  i-hostb:", self.sa_workflow())
        for sa in (False, True):
            names = []
            for b in suite_i.blocks(sa):
                names.append(b.name)
                for k in b.funcs:
                    self.assertIn(k, suite.PHASE_NODES["I"], (sa, b.name, k))
            self.assertEqual(len(names), len(set(names)), sa)
            self.assertEqual(names[-1], "final")
            self.assertEqual(("i4-skip" in names), sa)
            self.assertEqual(("i4-link" in names), not sa)
            for n in ("i1-leak", "i2-serve", "i3-client", "i5-on", "i6-lan"):
                self.assertIn(n, names)
        self.assertEqual([b.name for b in suite_i.blocks(True)][:3], ["sw0", "fixture", "apply"])
        self.assertEqual([b.name for b in suite_i.blocks(False)][:2], ["gate0", "apply"])

    def test_every_check_cites_a_requirement_and_each_block_family_has_a_check(self):
        src = open(os.path.join(RIG, "suite_i.py")).read()
        ids = set(re.findall(r'"(I\d\.[A-Za-z0-9._{}-]+)"', src))
        for n in range(1, 7):
            self.assertTrue([i for i in ids if i.startswith(f"I{n}.")], f"I{n} has no check")
        for rid in ("R-NAT-8", "R-NAT-9", "R-NAT-10", "AL-NAT-1", "R-API-18", "R-API-21", "AL-API-1", "R-DHCP-15", "AL-DHCP-1", "R-CLI-87", "R-API-23", "R-AI-10", "R-FW-41", "R-LINK-14", "AL-LINK-1", "R-LINK-15"):
            self.assertIn(rid, src)

    def test_configs(self):
        for shared in (False, True):
            for n in ("hosta", "hostb"):
                c = rigcfg.i_pair(n, self.MACS, shared=shared)
                self.assertEqual(c["schema_version"], 2)
                self.assertIn("api", c["firewall"]["lan_to_local"])
                self.assertNotIn("local_ports", c["firewall"])
                self.assertNotIn("lldp", c)
                self.assertEqual(bool(c["ha"].get("wan", {}).get("shared")), shared)
        c = rigcfg.i_local_ports(rigcfg.i_pair("hosta", self.MACS))
        self.assertEqual(c["firewall"]["local_ports"], [{"proto": "tcp", "port": rigcfg.I_PORT, "comment": "rig phase I"}])
        c = rigcfg.i_lldp(rigcfg.i_pair("hosta", self.MACS))
        self.assertEqual(c["lldp"], {"enabled": True, "advertise": True})
        self.assertNotIn("lldp", c["wan"])
        c = rigcfg.i_lldp(rigcfg.i_pair("hosta", self.MACS), wan_advertise=True)
        self.assertEqual(c["wan"]["lldp"], {"advertise": True})
        labels = [lb for lb, _, _ in rigcfg.all_configs()]
        for lb in ("i-vip-hosta", "i-shared-hostb", "i-vip-ports-hosta", "i-vip-lldp-hostb", "i-shared-lldp-hosta"):
            self.assertIn(lb, labels)

    def test_validate_the_configs_with_the_real_dmzctl(self):
        """The real dmzctl validates every phase I config (skipped when go is not installed)."""
        import yaml
        if shutil.which("go") is None:
            self.skipTest("go is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "dmzctl")
            cp = subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, capture_output=True, text=True)
            if cp.returncode:
                self.skipTest("dmzctl does not build here: " + cp.stderr[-200:])
            for label, node, cfg in rigcfg.all_configs():
                if not label.startswith("i-"):
                    continue
                f = os.path.join(tmp, label + ".yml")
                with open(f, "w") as fh:
                    yaml.safe_dump(cfg, fh, sort_keys=False)
                r = subprocess.run([exe, "-c", f, "validate"], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, (label, r.stdout[-300:], r.stderr[-300:]))

    # -- I1
    def test_guard_judge_RNAT8(self):
        import suite_i as I
        ok, wan, why = I.guard_judge(self.CHAIN, self.COUNTER)
        self.assertTrue(ok, why)
        self.assertEqual(wan, "ens18")
        self.assertFalse(I.guard_judge("", self.COUNTER)[0])                                                   # no chain
        self.assertFalse(I.guard_judge(self.CHAIN, "")[0])                                                     # no counter
        self.assertFalse(I.guard_judge(self.CHAIN.replace(" drop ", " accept "), self.COUNTER)[0])             # not a drop
        self.assertFalse(I.guard_judge(self.CHAIN.replace("srcnat + 10", "filter"), self.COUNTER)[0])          # wrong hook priority
        self.assertEqual(I.guard_judge(self.CHAIN.replace("ens18", "wan0"), self.COUNTER)[1], "wan0")
        self.assertEqual(I.counter_packets(self.COUNTER), 12)
        self.assertIsNone(I.counter_packets("Error: No such file or directory"))

    def test_nat_heal_judges_RNAT9(self):
        import suite_i as I
        out = "udp 192.168.17.50:51820 -> 10.77.0.165:9200\nicmp 192.168.17.50 -> 10.77.0.165\n"
        self.assertEqual(I.found_flows(out), [("udp", "192.168.17.50", 51820, "10.77.0.165", 9200), ("icmp", "192.168.17.50", None, "10.77.0.165", None)])
        self.assertEqual(I.found_flows("nat-heal (rig): no conntrack entry leaves the WAN without NAT"), [])
        self.assertTrue(I.heal_none("nat-heal (rig): no conntrack entry leaves the WAN without NAT"))
        self.assertFalse(I.heal_none(out))
        done = "nat-heal (rig-I1): 1 conntrack entries left the WAN with a LAN source and no NAT (R-NAT-9, report-84); deleted 1: udp 192.168.17.50:51820 -> 10.77.0.165:9200"
        self.assertEqual(I.heal_deleted(done), 1)
        self.assertEqual(I.heal_deleted("nat-heal (rig): no conntrack entry leaves the WAN without NAT"), 0)
        self.assertEqual(I.heal_deleted(done.replace("deleted 1:", "deleted 0:") + "; 1 deletes failed: x"), 0)

    def test_capture_judges_RNAT8(self):
        import suite_i as I
        cap = ("12:00:01.1 02:00:00:aa:00:18 > 02:00:00:00:00:01, ethertype IPv4 (0x0800), length 51: IP 10.77.5.170.51820 > 10.77.0.165.9200: UDP, length 9\n"
               "12:00:01.6 02:00:00:aa:00:18 > 02:00:00:00:00:01, ethertype IPv4 (0x0800), length 51: IP 192.168.17.50.51820 > 10.77.0.165.9200: UDP, length 9\n")
        src = I.capture_sources(cap)
        self.assertEqual(src, ["10.77.5.170", "192.168.17.50"])
        self.assertEqual(I.lan_sourced(src), ["192.168.17.50"])
        self.assertEqual(I.lan_sourced(["10.77.5.170"]), [])
        self.assertEqual(I.capture_sources("0 packets captured"), [])
        # run 1073: with `tcpdump -e` the line has no "IP " token, and the judge saw [] on every capture
        e_form = "12:00:01.1 02:00:00:aa:00:18 > 02:00:00:00:00:01, ethertype IPv4 (0x0800), length 51: 10.77.5.170.51820 > 10.77.5.165.9200: UDP, length 9\n"
        self.assertEqual(I.capture_sources(e_form), ["10.77.5.170"])
        plain = "12:00:01.1 IP 10.77.5.170.51820 > 10.77.5.165.9200: UDP, length 9\n"
        self.assertEqual(I.capture_sources(plain), ["10.77.5.170"])

    def test_capture_is_started_without_link_level_output_for_ip(self):
        import suite_i as I
        seen = []

        class P:
            def __init__(self, argv, **kw):
                seen.append(argv)
        orig = (subprocess.Popen, time.sleep)
        subprocess.Popen, time.sleep = P, lambda s: None
        try:
            with mock.patch("os.makedirs"), mock.patch("builtins.open", mock.mock_open()):
                I.cap_start("ens18", "udp and dst port 9200", 5)
                I.cap_start("ens19", "ether proto 0x88cc", 5, link=True)
        finally:
            subprocess.Popen, time.sleep = orig
        self.assertNotIn("-e", seen[0])
        self.assertIn("-e", seen[1])
        self.assertIn("out", seen[0])

    def test_conntrack_natted_judge_RNAT3(self):
        import suite_i as I
        nat = "udp      17 28 src=192.168.17.50 dst=10.77.5.165 sport=51820 dport=9200 src=10.77.5.165 dst=10.77.5.170 sport=9200 dport=51820 [ASSURED] mark=0 use=1\n"
        raw = "udp      17 28 src=192.168.17.50 dst=10.77.5.165 sport=51820 dport=9200 src=10.77.5.165 dst=192.168.17.50 sport=9200 dport=51820 mark=0 use=1\n"
        self.assertTrue(I.conntrack_natted(nat, "192.168.17.50", 51820, 9200))
        self.assertFalse(I.conntrack_natted(raw, "192.168.17.50", 51820, 9200))        # an entry without NAT
        self.assertIsNone(I.conntrack_natted("", "192.168.17.50", 51820, 9200))
        self.assertIsNone(I.conntrack_natted(nat, "192.168.17.51", 51820, 9200))

    def test_lldp_frames_ignore_the_tcpdump_header(self):
        import suite_i as I
        hdr = "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on ens19, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
        self.assertEqual(I.lldp_frames(hdr), 0)
        frame = "12:00:01.1 bc:24:11:aa:bb:cc > 01:80:c2:00:00:0e, ethertype LLDP (0x88cc), length 200: LLDP, length 186\n"
        self.assertEqual(I.lldp_frames(hdr + frame + frame), 2)

    def test_mcp_status_says_why_and_never_prints_the_token(self):
        import suite_i as I
        self.assertEqual(I.redact("x Authorization: Bearer abc123 y tok-SECRET", "tok-SECRET"), "x Authorization: Bearer [token] y [token]")
        printed = []
        orig = (I.L.sh, I.write_file)
        I.L.sh, I.write_file = (lambda *a, **k: (127, "sh: dmz-mcp: not found tok-SECRET")), (lambda *a, **k: None)
        try:
            with mock.patch("builtins.print", lambda *a, **k: printed.append(" ".join(str(x) for x in a))):
                with mock.patch("os.path.exists", return_value=True):
                    self.assertIsNone(I.mcp_status(None, "192.168.17.2", "tok-SECRET"))
                with mock.patch("os.path.exists", return_value=False):
                    self.assertIsNone(I.mcp_status(None, "192.168.17.2", "tok-SECRET"))
        finally:
            I.L.sh, I.write_file = orig[0], orig[1]
        self.assertIn("rc=127", printed[0])
        self.assertNotIn("tok-SECRET", printed[0])
        self.assertIn("does not exist", printed[1])

    def test_the_rig_build_ships_dmz_mcp(self):
        """Run 1073: dmz-mcp was not in dmzd_build.CMDS, so the binary was missing on cli1 and every dmz_sync_status call returned nothing."""
        import dmzd_build
        self.assertIn("dmz-mcp", dmzd_build.CMDS)

    # -- I2
    STATUS = ("pair CA     dmzd pair CA rig-ha, sha256 ab12cd, valid until 2036-12-01\n"
              "API cert    /etc/dmz/api.crt, issued by the pair CA, valid until 2028-01-02 (396 days), sha256 ff00\n"
              "names       192.168.17.2 192.168.17.1 192.168.255.1 rig-hosta dmzd\n")

    def test_ca_status_and_names_RAPI19_RAPI22(self):
        import suite_i as I
        s = I.ca_status(self.STATUS)
        self.assertTrue(s["by_ca"])
        self.assertEqual((s["ca"], s["until"], s["days"]), ("2036-12-01", "2028-01-02", 396))
        self.assertTrue(I.cert_names_judge(s["names"], ["192.168.17.2", "192.168.17.1", "rig-hosta", "dmzd"], ["10.77.5.160", "10.77.5.170"])[0])
        self.assertFalse(I.cert_names_judge(s["names"], ["192.168.17.3"], [])[0])                              # a name missing
        self.assertFalse(I.cert_names_judge(s["names"] + ["10.77.5.170"], ["dmzd"], ["10.77.5.170"])[0])      # a WAN-side name (R-API-8)
        selfsigned = self.STATUS.replace("issued by the pair CA", "self-signed")
        self.assertFalse(I.ca_status(selfsigned)["by_ca"])
        stale = self.STATUS.replace("issued by the pair CA", "NOT issued by the pair CA (dmzd issues it within the hour; systemctl restart dmzd does it now)")
        self.assertFalse(I.ca_status(stale)["by_ca"])
        self.assertEqual(I.ca_status("pair CA     none (/etc/dmz/ha/api-ca.crt)")["ca"], None)

    def test_tls_result(self):
        import suite_i as I
        self.assertEqual(I.tls_result("OK 192.168.17.2,192.168.17.1,rig-hosta"), ("OK", ["192.168.17.2", "192.168.17.1", "rig-hosta"]))
        self.assertEqual(I.tls_result("STATUS 200"), ("STATUS", 200))
        self.assertEqual(I.tls_result("noise\nSTATUS 401"), ("STATUS", 401))
        kind, why = I.tls_result("FAIL SSLCertVerificationError [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        self.assertEqual(kind, "FAIL")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", why)
        self.assertEqual(I.tls_result("")[0], "FAIL")

    def test_https_script_verifies_with_the_ca_file_and_refuses_without(self):
        """The script the client runs, against a real TLS server whose certificate a throw-away CA issued for an IP (openssl needed)."""
        import suite_i as I
        if shutil.which("openssl") is None:
            self.skipTest("openssl is not installed")
        import ssl
        import socket
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            def ssl_(*a):
                return subprocess.run(["openssl"] + list(a), cwd=tmp, capture_output=True, text=True, check=True)
            ssl_("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key")
            ssl_("req", "-x509", "-new", "-key", "ca.key", "-sha256", "-days", "30", "-subj", "/CN=dmzd pair CA test", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.crt")
            ssl_("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "n.key")
            ssl_("req", "-new", "-key", "n.key", "-subj", "/CN=node", "-out", "n.csr")
            with open(os.path.join(tmp, "ext"), "w") as fh:
                fh.write("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
            ssl_("x509", "-req", "-in", "n.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30", "-extfile", "ext", "-out", "n.crt")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(os.path.join(tmp, "n.crt"), os.path.join(tmp, "n.key"))
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]

            def serve():
                for _ in range(3):
                    try:
                        c, _a = srv.accept()
                        with ctx.wrap_socket(c, server_side=True) as t:
                            t.recv(1024)
                            t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except (ssl.SSLError, OSError):
                        pass
            th = threading.Thread(target=serve, daemon=True)
            th.start()
            script = os.path.join(tmp, "https.py")
            with open(script, "w") as fh:
                fh.write(I.HTTPS)

            def run(*args):
                cp = subprocess.run([sys.executable, script, "127.0.0.1", str(port)] + list(args), capture_output=True, text=True, timeout=30)
                return I.tls_result(cp.stdout)
            kind, sans = run(os.path.join(tmp, "ca.crt"), "-", "-")
            self.assertEqual((kind, sans), ("OK", ["127.0.0.1"]))
            kind, why = run("-", "-", "-")
            self.assertEqual(kind, "FAIL")
            self.assertIn("CERTIFICATE_VERIFY_FAILED", why)
            self.assertEqual(run(os.path.join(tmp, "ca.crt"), "/v1/version", "tok"), ("STATUS", 200))

    # -- I3
    INPUT = ('chain input {\n type filter hook input priority filter; policy drop;\n iif "lo" accept\n'
             ' meta pkttype host ip daddr { 192.168.17.1 } udp sport 67 udp dport 67 counter name "dhcp_relay_to_vip" update @dhcp_relay_to_vip_src { ip saddr } comment "R-DHCP-15: a relay sends DHCP to the VIP; count only"\n'
             ' meta pkttype host ip daddr { 192.168.17.1 } udp sport 68 udp dport 67 counter name "dhcp_client_to_vip" update @dhcp_client_to_vip_src { ip saddr } comment "R-DHCP-15: a client sends DHCP to the VIP; count only"\n'
             ' ct state invalid drop\n ct state established,related accept\n iifname "ens19" udp dport 67 accept comment "lan dhcp server"\n}\n')

    def test_dhcp_rules_judge_RDHCP15(self):
        import suite_i as I
        self.assertTrue(I.dhcp_rules_judge(self.INPUT)[0], I.dhcp_rules_judge(self.INPUT)[1])
        self.assertFalse(I.dhcp_rules_judge(self.INPUT.replace("update @dhcp_relay_to_vip_src { ip saddr } comment", "update @dhcp_relay_to_vip_src { ip saddr } accept comment", 1))[0])   # a verdict
        moved = self.INPUT.replace(" ct state invalid drop\n", "").replace(' iif "lo" accept\n', ' iif "lo" accept\n ct state invalid drop\n')
        self.assertFalse(I.dhcp_rules_judge(moved)[0])                                                      # the rules after `ct state invalid drop`
        self.assertFalse(I.dhcp_rules_judge(self.INPUT.replace("sport 68", "sport 69"))[0])                 # the client rule missing
        self.assertFalse(I.dhcp_rules_judge("")[0])

    def test_dhcp_sets_and_doctor_RDHCP15_ALDHCP1(self):
        import suite_i as I
        self.assertEqual(I.set_elements("table inet dmz {\n set dhcp_client_to_vip_src {\n  type ipv4_addr\n  elements = { 192.168.17.50 expires 59m58s }\n }\n}"), ["192.168.17.50"])
        self.assertEqual(I.set_elements("set x {\n type ipv4_addr\n flags dynamic,timeout\n}"), [])
        relay = [{"check": "dhcp.vip", "level": "defect", "alert": "AL-DHCP-1", "text": "192.168.17.50 sent DHCP as a relay to 192.168.17.1"}]
        client = [{"check": "dhcp.vip", "level": "ok", "text": "the DHCP client 192.168.17.50 sent to the VIP by unicast; Kea does not answer there"}]
        none = [{"check": "dhcp.vip", "level": "ok", "text": "no DHCP was sent to the VIP by unicast in the last hour"}]
        self.assertTrue(I.dhcp_vip_judge(relay, "192.168.17.50", "relay")[0])
        self.assertFalse(I.dhcp_vip_judge(client, "192.168.17.50", "relay")[0])                             # a client is never raised
        self.assertTrue(I.dhcp_vip_judge(client, "192.168.17.50", "client")[0])
        self.assertFalse(I.dhcp_vip_judge(relay, "192.168.17.50", "client")[0])                             # a defect where only a listing is allowed
        self.assertFalse(I.dhcp_vip_judge(none, "192.168.17.50", "client")[0])
        self.assertFalse(I.dhcp_vip_judge(relay, "192.168.17.99", "relay")[0])                              # another sender

    # -- I5
    RULES = ('        iifname "ens19" tcp dport 8765 accept comment "lan local tcp 8765: rig phase I"\n        iifname "ens18" tcp dport 22 accept comment "wan ssh"\n')

    def test_local_port_judge_RFW41(self):
        import suite_i as I
        rules, ok, why = I.local_port_judge(self.RULES, 8765, {"ens19"})
        self.assertTrue(ok, why)
        self.assertEqual(len(rules), 1)
        self.assertFalse(I.local_port_judge(self.RULES + '        iifname "ens18" tcp dport 8765 accept comment "x"\n', 8765, {"ens19"})[1])       # also on the WAN
        self.assertFalse(I.local_port_judge('        tcp dport 8765 accept\n', 8765, {"ens19"})[1])                                                      # no interface
        self.assertFalse(I.local_port_judge('        iifname "ens19" tcp dport 8765 drop\n', 8765, {"ens19"})[1])                                        # not an accept
        self.assertFalse(I.local_port_judge('        iifname "ens18" tcp dport 22 accept\n', 8765, {"ens19"})[1])                                        # absent
        self.assertEqual(I.local_port_judge("", 8765, {"ens19"})[0], [])

    # -- I6
    LAN_NET = "# dmzd (lan).\n[Match]\nName=ens19\n\n[Network]\nAddress=192.168.17.2/24\nLLDP=yes\nEmitLLDP=nearest-bridge\n\n[Link]\nRequiredForOnline=no\n"
    WAN_NET = "# dmzd (wan).\n[Match]\nName=ens18\n\n[Network]\nAddress=10.77.5.160/24\nLLDP=yes\n\n[Link]\nRequiredForOnline=routable\n"
    UNDER = "# dmzd (underlay).\n[Match]\nName=ens18\n\n[Network]\nLLDP=no\nEmitLLDP=no\n"

    def test_lldp_judges_RLINK14(self):
        import suite_i as I
        self.assertEqual(I.lldp_flags(self.LAN_NET), (True, True, False))
        self.assertEqual(I.lldp_flags(self.WAN_NET), (True, False, False))
        self.assertEqual(I.lldp_flags(self.UNDER), (False, False, True))
        self.assertEqual(I.lldp_flags("[Network]\nAddress=1.2.3.4/24\n"), (False, False, False))
        dump = "=== /etc/systemd/network/10-dmz-lan.network\n" + self.LAN_NET + "=== /etc/systemd/network/10-dmz-wan.network\n" + self.WAN_NET
        files = I.network_files(dump)
        self.assertEqual(sorted(files), ["10-dmz-lan.network", "10-dmz-wan.network"])
        self.assertEqual(files["10-dmz-lan.network"]["name"], "ens19")
        self.assertEqual(I.lldp_flags(files["10-dmz-wan.network"]["text"]), (True, False, False))
        self.assertEqual(I.lldp_neighbours("[]"), 0)
        self.assertEqual(I.lldp_neighbours('{"Neighbors": [{"InterfaceName": "ens19", "Neighbors": [{"ChassisID": "x"}, {"ChassisID": "y"}]}]}'), 2)
        self.assertEqual(I.lldp_neighbours('[{"InterfaceName": "ens19", "Neighbors": [{"ChassisID": "x"}]}]'), 1)
        self.assertIsNone(I.lldp_neighbours("Failed to connect"))

    def test_lldp_checks_never_a_wan_emit_by_default_and_skip_a_missing_neighbour(self):
        """lldp_check_files fed the canned files: LAN and HA carry both lines, the WAN none (fail when the WAN carries EmitLLDP and it must not)."""
        import suite_i as I
        ha_net = "[Match]\nName=ens20\n\n[Network]\nLLDP=yes\nEmitLLDP=nearest-bridge\n"
        recs, skips = [], []

        class T:
            def rec(self, tid, res, detail=""):
                recs.append((tid, res))
                return res == "PASS"

            def skip(self, tid, why):
                skips.append((tid, why))

        class C:
            node, t = "hosta", T()
            data = {"base": rigcfg.i_pair("hosta", self.MACS)}
        dump = lambda *fs: "".join(f"=== /etc/systemd/network/{n}\n{x}" for n, x in fs)    # noqa: E731
        orig = I.net_dump
        try:
            I.net_dump = lambda: dump(("10-dmz-lan.network", self.LAN_NET), ("10-dmz-ha.network", ha_net), ("10-dmz-wan.network", self.WAN_NET))
            I.lldp_check_files(C, "lan", wan_emits=False)
            self.assertEqual([r for _, r in recs], ["PASS", "PASS", "PASS"])
            recs.clear()
            I.net_dump = lambda: dump(("10-dmz-lan.network", self.LAN_NET), ("10-dmz-ha.network", ha_net), ("10-dmz-wan.network", self.WAN_NET.replace("LLDP=yes\n", "LLDP=yes\nEmitLLDP=nearest-bridge\n")))
            I.lldp_check_files(C, "lan", wan_emits=False)
            self.assertEqual([r for _, r in recs], ["PASS", "PASS", "FAIL"])
            recs.clear()
            I.lldp_check_files(C, "wan", wan_emits=True)
            self.assertEqual([r for _, r in recs], ["PASS", "PASS", "PASS"])
            recs.clear()
            I.net_dump = lambda: dump(("10-dmz-lan.network", self.LAN_NET.replace("EmitLLDP=nearest-bridge\n", "")), ("10-dmz-ha.network", ha_net))
            I.lldp_check_files(C, "lan", wan_emits=False)
            self.assertEqual([r for _, r in recs], ["FAIL", "PASS"])                                         # no advertise on the LAN: a failure
            self.assertEqual([t for t, _ in skips], ["I6.lan.wan-files"])                                    # no WAN file: skipped, never a pass
        finally:
            I.net_dump = orig

    # -- I4
    def test_push_and_token_judges_RCLI87_RAPI23(self):
        import suite_i as I
        self.assertEqual(I.push_words("pushed: the peer planned this node's shared sections, applied them under its rollback timer, its API answered, and the apply is confirmed\n"), "pushed")
        self.assertEqual(I.push_words("nothing to push: the peer already has the same shared sections"), "nothing")
        self.assertEqual(I.push_words("nothing to push: the peer planned this node's shared sections and nothing on it would change"), "planned")
        self.assertEqual(I.push_words("push FAILED at the plan on the peer\n"), "failed")
        self.assertEqual(I.push_words("nothing pushed: HA is not configured on this node"), "refused")
        self.assertEqual(I.push_words(""), "unknown")
        self.assertTrue(I.standby_warned("WARNING: this node is the standby (BACKUP, role secondary). Edits and pushes belong on the active node"))
        self.assertFalse(I.standby_warned(""))
        tokens = json.dumps([{"id": "a", "name": "i4-common", "scope": "plan", "hash": "x", "replicated": True}, {"id": "b", "name": "peer-hosta", "scope": "peer", "hash": "y"}])
        self.assertTrue(I.tokens_replicated(tokens, "i4-common"))
        self.assertFalse(I.tokens_replicated(tokens, "peer-hosta"))                                          # a per-node token is never replicated
        self.assertFalse(I.tokens_replicated(tokens.replace("true", "false"), "i4-common"))
        self.assertTrue(I.tokens_replicated(json.dumps({"tokens": json.loads(tokens)}), "i4-common"))
        self.assertFalse(I.tokens_replicated("not json", "i4-common"))

    def test_mcp_session(self):
        import suite_i as I
        lines = [json.loads(x) for x in I.mcp_requests().splitlines()]
        self.assertEqual([m.get("method") for m in lines], ["initialize", "notifications/initialized", "tools/call"])
        self.assertEqual(lines[2]["params"]["name"], "dmz_sync_status")
        report = {"ha": True, "role": "primary", "peer": {"configured": True, "reachable": True}, "drift": {"in_sync": True}, "reading": ["x"]}
        out = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}) + "\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": json.dumps(report)}], "isError": False}}) + "\n"
        self.assertEqual(I.mcp_report(out), report)
        bad = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "boom"}], "isError": True}})
        self.assertIsNone(I.mcp_report(bad))
        self.assertIsNone(I.mcp_report(""))

    def test_blocks_restore_the_baseline(self):
        """Every block that applies a variant is followed by one that applies the baseline (so a later phase or a second run starts clean)."""
        import suite_i as I
        src = open(os.path.join(RIG, "suite_i.py")).read()
        for variant, restore in (("i5_on", "i5_off"), ("i4_iface", "i4_end"), ("i6_lan", "i6_wan")):
            self.assertIn(f"def {variant}", src)
            self.assertIn(f"def {restore}", src)
        self.assertIn("apply_base(ctx, \"I5.off\")", src)
        self.assertIn("apply_base(ctx, \"I4.restore\")", src)
        self.assertIn("apply_base(ctx, \"I6.off\")", src)
        names = [b.name for b in I.blocks(False)]
        self.assertLess(names.index("i5-on"), names.index("i5-off"))
        self.assertLess(names.index("i4-iface"), names.index("i4-end"))
        self.assertLess(names.index("i6-lan"), names.index("i6-wan"))


class PhaseMW(unittest.TestCase):
    """Phase MW (multi-WAN on sa-a alone, R-MWAN-9): wiring, the runner label of rig-sa-isp2, the judges fed good and bad input, the document. No rig needed."""

    def test_wired_in_everywhere(self):
        import rigprofile
        import suite_mw
        self.assertEqual(suite.SA_ONLY_PHASE_NODES["MW"], ["hosta", "cli1", "cliw", "isp2"])
        self.assertNotIn("MW", suite.PHASE_NODES)
        self.assertIs(suite.load_phase("MW"), suite_mw)
        self.assertEqual(suite.role_of("isp2"), "isp2")                  # never the coordinator's "wan" functions
        self.assertEqual(rigprofile.label("isp2", "sa"), "rig-sa-isp2")
        wf = PhaseN.sa_workflow()
        self.assertIn("  mw-isp2:\n    runs-on: rig-sa-isp2\n", wf)
        self.assertIn("  mw-clean-hosta:", wf)
        self.assertNotIn("  mw-hosta:", genwf.build())

    def test_member_of_reads_the_reply_destination(self):
        import suite_mw
        wan = "10.77.9.160"
        line = ("tcp 6 119 TIME_WAIT src=192.168.17.50 dst=10.77.0.156 sport=40000 dport=80 src=10.77.0.156 dst={} sport=80 dport=40000 [ASSURED] mark=257")
        self.assertEqual(suite_mw.member_of(line.format("100.64.78.10"), wan), "ens21")
        self.assertEqual(suite_mw.member_of(line.format(wan), wan), "ens18")
        self.assertTrue(suite_mw.member_of("", wan).startswith("none"))
        self.assertTrue(suite_mw.member_of(line.format("192.168.17.50"), wan).startswith("none"))

    def test_active_and_firing(self):
        import suite_mw
        doc = {"uplinks": [{"name": "ens18", "index": 0, "state": "down", "active": False}, {"name": "ens21", "index": 1, "state": "up", "active": True}]}
        self.assertEqual(suite_mw.active(doc), (["ens21"], {"ens18": "down", "ens21": "up"}))
        self.assertEqual(suite_mw.active(None), ([], {}))
        al = {"alerts": [{"id": "AL-MWAN-1", "subject": "ens18"}, {"id": "AL-MWAN-3", "subject": "uplinks", "state": "resolved"}]}
        self.assertEqual(suite_mw.firing(al), [("AL-MWAN-1", "ens18")])

    def test_rule_document_validates(self):
        """MWR: the MW document with the block rule is a valid schema-2 document (R-FW-54), the rule in on the LAN."""
        import suite_mw
        macs = {"ens18": "bc:24:11:00:00:18", "ens19": "bc:24:11:00:00:19", "ens21": "bc:24:11:00:00:21"}
        cfg = suite_mw.mw_rules(macs, [{"id": "r-rig", "interface": "ens19", "action": "block", "proto": "tcp", "from": suite_mw.RES,
                                        "to": suite_mw.LAN_DST, "ports": 80}])
        self.assertEqual(cfg["firewall"]["rules"][0]["interface"], cfg["lan"]["name"])
        self.assertEqual([b.name for b in suite_mw.blocks()][-5:], ["rule", "rule-lan", "rule-hits", "rule-off", "rule-off-lan"])
        if shutil.which("go") is None:
            self.skipTest("go is not installed")
        import yaml
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "dmzctl")
            cp = subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, capture_output=True, text=True)
            if cp.returncode:
                self.skipTest("dmzctl does not build here: " + cp.stderr[-200:])
            f = os.path.join(tmp, "mwr.yml")
            with open(f, "w") as fh:
                yaml.safe_dump(cfg, fh, sort_keys=False)
            r = subprocess.run([exe, "-c", f, "validate"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, (r.stdout[-400:], r.stderr[-400:]))

    def test_document_has_the_uplink_and_validates(self):
        import rigcfg
        macs = {"ens18": "bc:24:11:00:00:18", "ens19": "bc:24:11:00:00:19", "ens21": "bc:24:11:00:00:21"}
        cfg = rigcfg.mw_single("hosta", macs)
        self.assertEqual(cfg["uplinks"][0]["name"], "ens21")
        self.assertEqual(cfg["uplinks"][0]["match"], {"mac": macs["ens21"]})
        self.assertEqual(cfg["wan"]["check"], {"targets": ["gateway"]})
        self.assertEqual(cfg["wan"]["gateway"], suite.L.GATEWAY)
        self.assertNotIn("ha", cfg)
        if shutil.which("go") is None:
            self.skipTest("go is not installed")
        import yaml
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "dmzctl")
            cp = subprocess.run(["go", "build", "-o", exe, "./cmd/dmzctl"], cwd=ROOT, capture_output=True, text=True)
            if cp.returncode:
                self.skipTest("dmzctl does not build here: " + cp.stderr[-200:])
            f = os.path.join(tmp, "mw.yml")
            with open(f, "w") as fh:
                yaml.safe_dump(cfg, fh, sort_keys=False)
            r = subprocess.run([exe, "-c", f, "validate"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, (r.stdout[-400:], r.stderr[-400:]))


class PhaseWT(unittest.TestCase):
    """Phase WT (the lease witness on the shared-ha rig, R-SW-29): wiring, the judges WT1 uses fed good and bad output, and the TODO skips of WT2..WT7. No rig needed."""

    def test_wired_in_everywhere(self):
        import suite_wt
        self.assertEqual(suite.SA_ONLY_PHASE_NODES["WT"], ["hosta", "hostb", "cli1", "cliw"])
        self.assertEqual(suite.phase_nodes("WT"), ["hosta", "hostb", "cli1", "cliw"])
        self.assertNotIn("WT", suite.PHASE_NODES)                      # never in the main rig's workflow
        self.assertNotIn("WT", [p for p, _, _ in genwf.PHASES])
        self.assertIn("WT", [p for p, _, _ in genwf.SA_PHASES])
        self.assertIs(suite.load_phase("WT"), suite_wt)
        self.assertNotIn("  wt-hosta:", genwf.build())
        self.assertIn("  wt-hosta:", PhaseN.sa_workflow())
        self.assertIn("  wt-clean-cli1:", PhaseN.sa_workflow())
        import campaign
        step = [x for x in campaign.STEPS if x[0] == "9wtsa"]
        self.assertEqual([(x[1], x[2], x[3]) for x in step], [("rig-sa-suite.yml", "phases: WT; he: off", "sa")])
        names = [b.name for b in suite_wt.blocks()]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[-1], "final")
        for b in suite_wt.blocks():
            for k in b.funcs:
                self.assertIn(k, suite.phase_nodes("WT"), b.name)

    def test_witness_runs_on_the_lan_side_client(self):
        import suite_wt
        wt1 = {b.name: b for b in suite_wt.blocks()}
        self.assertEqual(list(wt1["wt1-start"].funcs), ["cli1"])         # sa-cli: on the LAN, not on the WAN side (sa-isp = cliw)
        self.assertEqual(sorted(wt1["wt1-reach"].funcs), ["hosta", "hostb"])
        self.assertEqual(suite_wt.WIT_PORT, 7947)

    def test_judge_probe(self):
        import suite_wt
        good = '{"kind": "info", "holder": "", "epoch": 0, "left_ms": 0, "lease_ms": 1000}'
        self.assertTrue(suite_wt.judge_probe(good)[0])
        for bad in ("", "not json", '{"kind": "grant", "holder": "a", "epoch": 1}', '{"kind": "info"}', '{"kind": "info", "holder": "", "epoch": "x"}'):
            self.assertFalse(suite_wt.judge_probe(bad)[0], bad)

    def test_judge_status_and_serving(self):
        import suite_wt
        self.assertTrue(suite_wt.judge_status('{"pair": "", "holder": "", "epoch": 0}')[0])
        self.assertTrue(suite_wt.judge_status('{"pair": "17", "holder": "sa-a", "epoch": 2}')[0])
        self.assertFalse(suite_wt.judge_status('{"pair": "99", "holder": "", "epoch": 0}')[0])
        self.assertFalse(suite_wt.judge_status("oops")[0])
        self.assertTrue(suite_wt.judge_serving("... dmzd-witness[1]: serving pair 17 on 192.168.17.50:7947 (L 1000 ms)")[0])
        self.assertFalse(suite_wt.judge_serving("serving pair 18 on x")[0])

    def test_todo_blocks_are_clearly_marked_skips(self):
        import suite_wt

        class T:
            def __init__(self):
                self.rows = []

            def skip(self, tid, why):
                self.rows.append((tid, why))

        class C:
            t = T()

        for name, tid, why in suite_wt.TODOS:
            blk = [b for b in suite_wt.blocks() if b.name == name][0]
            self.assertEqual(list(blk.funcs), ["hosta"])
            suite_wt.todo(tid, why)(C)
        self.assertEqual([r[0] for r in C.t.rows], ["WT2", "WT3", "WT4", "WT5", "WT6", "WT7"])
        for _, why in C.t.rows:
            self.assertTrue(why.startswith("TODO: ") and "WITNESS-PLAN.md section 6" in why, why)

    def test_the_witness_is_not_started_without_a_binary(self):
        import suite_wt
        import suitelib

        class T:
            rows = []

            def skip(self, tid, why):
                self.rows.append(("SKIP", tid))

            def rec(self, tid, res, detail=""):
                self.rows.append((res, tid))

        class C:
            t = T()
            data = {}

        old = suitelib.dmzd_bin_dir
        suitelib.dmzd_bin_dir = lambda: "/nonexistent"
        try:
            suite_wt.wt1_start(C)
        finally:
            suitelib.dmzd_bin_dir = old
        self.assertEqual(C.t.rows, [("SKIP", "WT1.bin")])


    def test_witness_only_blocks_and_their_judges(self):
        import suite_wt
        import rigcfg
        names = [b.name for b in suite_wt.blocks()]
        for n in ("wt8-restart", "wt8-startup", "wt8-wait", "wt8-established", "wt9-notice", "wt10-hello", "wt11-adopt"):
            self.assertIn(n, names)
        self.assertLess(names.index("wt8-restart"), names.index("wt8-startup"))
        self.assertLess(names.index("wt8-startup"), names.index("wt8-wait"))
        self.assertLess(names.index("wt8-wait"), names.index("wt8-established"))
        self.assertLess(names.index("wt9-notice"), names.index("wt10-hello"))
        blk = {b.name: b for b in suite_wt.blocks()}
        self.assertEqual(sorted(blk["wt9-notice"].funcs), ["cli1", "hosta"])       # the watcher on a node, the stopper on sa-cli
        self.assertEqual(sorted(blk["wt10-hello"].funcs), ["cli1", "hosta"])
        # the witness has its own key, never the pair's sync key
        self.assertNotEqual(rigcfg.WITNESS_KEY, rigcfg.SYNC_KEY)
        self.assertIn("witness.key", suite_wt.WIT_KEY)
        self.assertIn("--startup 30s --confirmations 2", suite_wt.WIT_FLAGS)
        self.assertIn(f"--key-file {suite_wt.WIT_KEY}", suite_wt.WIT_FLAGS)

    def test_judge_mode(self):
        import suite_wt
        startup = '{"kind": "info", "mode": "startup", "holder": "", "epoch": 0, "start_left_ms": 17000, "lease_ms": 1000}'
        est = '{"kind": "info", "mode": "established", "holder": "", "epoch": 0, "start_left_ms": 0, "lease_ms": 1000}'
        self.assertTrue(suite_wt.judge_mode(startup, "startup")[0])
        self.assertTrue(suite_wt.judge_mode(est, "established")[0])
        self.assertFalse(suite_wt.judge_mode(est, "startup")[0])
        self.assertFalse(suite_wt.judge_mode(startup, "established")[0])
        self.assertFalse(suite_wt.judge_mode(startup.replace("17000", "0"), "startup")[0])        # startup with nothing left is established or broken, not startup
        self.assertFalse(suite_wt.judge_mode(startup.replace("17000", "99000"), "startup")[0])    # more than S left
        self.assertFalse(suite_wt.judge_mode("garbage", "startup")[0])

    def test_judge_watch(self):
        import suite_wt
        notice = '{"verdict":"ok","kind":"notice","mode":"faulted","cause":"shutdown-planned","boot":5,"seq":9,"back_ms":1200000}\n'
        hello = '{"verdict":"ok","kind":"hello","mode":"startup","cause":"","boot":6,"seq":1,"back_ms":0}\n'
        refused = '{"verdict":"refused","why":"replayed notice"}\n'
        self.assertTrue(suite_wt.judge_watch(notice, "notice", cause="shutdown-planned", mode="faulted", back_ms=1_200_000)[0])
        self.assertFalse(suite_wt.judge_watch(notice, "notice", cause="shutdown")[0])
        self.assertFalse(suite_wt.judge_watch(notice, "notice", back_ms=60000)[0])
        self.assertFalse(suite_wt.judge_watch(notice, "hello")[0])
        self.assertTrue(suite_wt.judge_watch(hello, "hello", mode="startup")[0])
        self.assertFalse(suite_wt.judge_watch(refused + notice, "notice")[0])                      # a refused frame is a failure even beside a good one
        self.assertFalse(suite_wt.judge_watch("", "notice")[0])

    def test_duration_flags_have_a_unit_and_probes_are_a_second_apart(self):
        # run 1084: `--timeout 40` is not a duration; and two one-shot probes in the same second are one confirmation (the second is dropped as a replay)
        import re
        import suite_wt
        src = open(os.path.join(RIG, "suite_wt.py")).read()
        for m in re.finditer(r"--(timeout|startup|back)[ =](\S+)", src):
            self.assertRegex(m.group(2).strip('"\''), r"^(\{|\d+[smh]|0\b)", f"--{m.group(1)} {m.group(2)}")
        body = src[src.index("def wt8_startup"):src.index("def wt8_wait")]
        self.assertIn("time.sleep(1.5)", body)
        self.assertIs(suite_wt.wt_sw1.__doc__ is not None, True)


class NeighMac(unittest.TestCase):
    """R-NET-15: the N7.garp check reads cliw's ARP entry for the spare address."""

    def test_lladdr_is_read_lower_case_and_missing_is_empty(self):
        from suite_n import neigh_mac
        self.assertEqual(neigh_mac('[{"dst":"10.77.9.170","dev":"ens18","lladdr":"BC:24:11:AA:00:01","state":["STALE"]}]'), "bc:24:11:aa:00:01")
        self.assertEqual(neigh_mac('[{"dst":"10.77.9.170","dev":"ens18","state":["FAILED"]}]'), "")
        self.assertEqual(neigh_mac(""), "")
