# SPDX-License-Identifier: GPL-2.0-only
"""Phases R and Z (tests/rig/suite_r.py, bootprobe.py, timingfmt.py): the pure helpers, the probe against fakes, the line format, the wiring and the workflow chain. No rig needed."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))
import bootprobe as BP  # noqa: E402
import genwf  # noqa: E402
import suite  # noqa: E402
import suite_r as R  # noqa: E402
import timingfmt as TF  # noqa: E402


class Samples(unittest.TestCase):
    def test_compress_keeps_the_first_and_every_change(self):
        s = [(0, "BACKUP"), (1, "BACKUP"), (2, "MASTER"), (3, "MASTER"), (4, "BACKUP")]
        self.assertEqual(R.compress(s), [(0, "BACKUP"), (2, "MASTER"), (4, "BACKUP")])
        self.assertEqual(R.compress([]), [])

    def test_master_spans(self):
        self.assertEqual(R.master_spans([(0, "BACKUP"), (2, "MASTER"), (5, "BACKUP"), (8, "MASTER")], 10), [(2, 5), (8, 10)])

    def test_split_brain_is_the_longest_overlap(self):
        a = [(0, "MASTER"), (10, "BACKUP")]
        b = [(0, "BACKUP"), (9, "MASTER")]
        self.assertAlmostEqual(R.longest_overlap(a, b, 20), 1.0)
        self.assertEqual(R.longest_overlap(a, [(0, "BACKUP")], 20), 0.0)
        self.assertEqual(R.longest_overlap([(0, "MASTER")], [(5, "MASTER")], 12), 7.0)

    def test_first_after_counts_the_state_in_force_at_t0(self):
        c = [(0, "MASTER"), (10, "FAULT"), (20, "BACKUP")]
        self.assertEqual(R.first_after(c, 5, "MASTER"), 0.0)
        self.assertEqual(R.first_after(c, 5, "FAULT"), 5)
        self.assertEqual(R.first_after(c, 12, "BACKUP"), 8)
        self.assertIsNone(R.first_after(c, 25, "MASTER"))

    def test_ever(self):
        c = [(0, "BACKUP"), (10, "FAULT")]
        self.assertTrue(R.ever(c, "FAULT", 5))
        self.assertFalse(R.ever(c, "MASTER", 5))
        self.assertTrue(R.ever([(0, "MASTER")], "MASTER", 5))        # MASTER already at t0 counts


class Limits(unittest.TestCase):
    def test_limit_verdict(self):
        self.assertEqual(R.limit_verdict(10.0, 20.0)[0], "PASS")
        self.assertEqual(R.limit_verdict(25.0, 20.0)[0], "FAIL")
        self.assertEqual(R.limit_verdict(7.0, None)[0], "INFO")         # no number in the spec: never a failure
        self.assertEqual(R.limit_verdict(None, 20.0)[0], "FAIL")        # a limit exists and the event never happened
        self.assertEqual(R.limit_verdict(None, None)[0], "INFO")

    def test_derived_limits_come_from_the_spec_numbers(self):
        self.assertEqual(R.derived_ready_limit(True), 3.0 + 60.0 + 10.0)    # R-SW-6: listen + sync bound + slack
        self.assertIsNone(R.derived_ready_limit(False))                      # a VIP pair has no number: info
        self.assertAlmostEqual(R.derived_master_limit(), 3.0 + 3.6 + 10.0)   # R-SW-7 listen + master-down + slack


class Rec(unittest.TestCase):
    def test_every_timing_check_has_nn_n_s_in_the_detail_and_a_timing_line(self):
        out = []

        class T:
            phase = "Z"

            def rec(self, tid, res, detail=""):
                out.append((tid, res, detail))

        import io
        import contextlib
        buf = io.StringIO()
        old = TF.to_journal
        TF.to_journal = lambda **kw: True                           # no logger in the test
        try:
            with contextlib.redirect_stdout(buf):
                R.rec_limit(T(), "B1.ready-after-guard", "hostb", 12.34, 73.0, "ready", "derived", milestone="ready")
                R.rec_limit(T(), "R4.fault", "hostb", None, None, "fault", "no number", milestone="fault")
        finally:
            TF.to_journal = old
        self.assertEqual(out[0][1], "PASS")
        self.assertRegex(out[0][2], r"\[12\.3 s\]")
        self.assertIn("TIMING Z.B1.ready-after-guard hostb 12.3", buf.getvalue())
        self.assertEqual(out[1][1], "PASS")                          # an info record is a PASS that says so
        self.assertIn("not reached", out[1][2])
        self.assertEqual(buf.getvalue().count("TIMING"), 1)         # nothing to print for a milestone that never came


class Milestones(unittest.TestCase):
    def names(self, role, shared):
        return [m["name"] for m in R.milestones(role, shared, "192.168.17.3", "/x/dmzctl", "/b")]

    def test_converged_milestone_without_a_daemon_counts_as_reached(self):
        # report-38: a rig node has no dmzd daemon; "the daemon is not running" is unknown, only a running daemon's "not converged" holds it back
        import subprocess
        cmd = R.CONVERGED_CMD.format(ctl="CTL")
        for out, rc, want in (("dmzctl: the daemon is not running: it alone can say", 1, 0), ("not converged: kea", 1, 1), ("", 0, 0)):
            r = subprocess.run(["bash", "-c", f"CTL() {{ echo '{out}'; return {rc}; }}; " + cmd], capture_output=True, text=True)
            self.assertEqual(r.returncode, want, f"{out!r}: {r.stderr}")

    def test_network_online_note_names_the_links_that_are_not_configured(self):
        out = "IDX LINK TYPE OPERATIONAL SETUP\n  1 lo loopback carrier unmanaged\n  2 ens18 ether routable configured\n  5 ens21 ether degraded configuring\nTimeout occurred while waiting for network connectivity."
        self.assertEqual(R.network_online_note(out), "wait-online TIMED OUT; links not configured: ens21=configuring")
        self.assertIn("none", R.network_online_note("  2 ens18 ether routable configured"))

    def test_online_dropin_is_written_once_and_networkd_reloaded(self):
        import os, tempfile
        calls = []
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "20-ethernet.network.d", "10-rig-mtu.conf")
            ch, _ = R.ensure_online_dropin(path, "[Link]\nRequiredForOnline=no\n", lambda c: calls.append(c))
            self.assertTrue(ch)
            self.assertEqual(open(path).read(), "[Link]\nRequiredForOnline=no\n")
            ch2, _ = R.ensure_online_dropin(path, "[Link]\nRequiredForOnline=no\n", lambda c: calls.append(c))
            self.assertFalse(ch2)
        self.assertEqual(calls, ["networkctl reload"])

    def test_standby_list(self):
        n = self.names("standby", True)
        for want in ("keepalived", "guard", "nft_hold", "nft_full", "kea", "dnsdist", "dnsdist_answers", "names", "converged", "paired", "overlay",
                     "kea_hot_standby", "names_table", "vrrp_backup", "ready"):
            self.assertIn(want, n)
        self.assertNotIn("vrrp_master", n)

    def test_alone_list_has_the_serving_milestones(self):
        n = self.names("alone", False)
        for want in ("vrrp_master", "serves_wan", "lan_vip", "dhcp_listening", "kea_ha_readable"):
            self.assertIn(want, n)
        self.assertNotIn("overlay", n)                               # the peer is dark: no handshake to wait for

    def test_the_wan_milestone_follows_the_topology(self):
        shared = {m["name"]: m for m in R.milestones("alone", True, "x", "c", "/b")}
        vip = {m["name"]: m for m in R.milestones("alone", False, "x", "c", "/b")}
        self.assertIn("wan0", shared["serves_wan"]["cmd"])
        self.assertIn("ens18", vip["serves_wan"]["cmd"])
        self.assertEqual({m["kind"] for m in shared.values()}, {"unit", "cmd"})

    def test_probe_config_is_json(self):
        cfg = R.probe_config("B1", "hostb", "standby", True, "192.168.17.3", "/x/dmzctl", "/b", "321", "abcd1234")
        self.assertEqual(json.loads(json.dumps(cfg))["case"], "B1")
        self.assertEqual(cfg["phase"], "Z")

    def test_units_carry_the_dead_man_and_the_cleanup(self):
        svc, tmr = R.deadman_units("/var/lib/dmz-rig/rollback.sh", 20)
        self.assertIn("OnBootSec=20min", tmr)
        self.assertIn("ExecStart=/var/lib/dmz-rig/rollback.sh", svc)
        self.assertIn(R.P_PROBE_UNIT, svc)                          # the rollback disables the probe unit too
        u = R.probe_unit("/usr/bin/python3", "/s/bootprobe.py", "/c.json")
        self.assertIn("WantedBy=sysinit.target", u)
        self.assertIn("ExecStart=/usr/bin/python3 /s/bootprobe.py run /c.json", u)

    def test_rows_of_the_newest_boot(self):
        txt = "\n".join(json.dumps(r) for r in (
            {"milestone": "keepalived", "seconds": 9.0, "boot_id": "old"},
            {"milestone": "keepalived", "seconds": 12.5, "boot_id": "new"},
            {"milestone": "ready", "seconds": 40.0, "boot_id": "new"})) + "\nnot json\n"
        self.assertEqual(R.load_rows(txt), {"keepalived": 12.5, "ready": 40.0})
        self.assertEqual(R.load_rows(txt, "old"), {"keepalived": 9.0})
        self.assertEqual(R.load_rows(""), {})
        self.assertEqual(R.missing({"a": 1}, ["a", "b"]), ["b"])


class Probe(unittest.TestCase):
    def test_unit_monotonic(self):
        self.assertAlmostEqual(BP.unit_monotonic("ActiveState=active\nActiveEnterTimestampMonotonic=12345678\n"), 12.345678)
        self.assertIsNone(BP.unit_monotonic("ActiveState=inactive\nActiveEnterTimestampMonotonic=0\n"))
        self.assertIsNone(BP.unit_monotonic("ActiveState=active\nActiveEnterTimestampMonotonic=0\n"))

    def test_run_logs_each_milestone_once_with_the_time_since_boot(self):
        clock = {"t": 1.0}
        reached = {"nft_hold": 3.0, "converged": 8.0}

        def sh(cmd, timeout=8):
            if cmd.startswith("systemctl show"):
                return 0, "ActiveState=active\nActiveEnterTimestampMonotonic=5000000\n"
            name = [k for k in reached if k in cmd]
            return (0 if name and clock["t"] >= reached[name[0]] else 1), ""

        def sleep(s):
            clock["t"] += s

        ms = [{"name": "keepalived", "kind": "unit", "unit": "keepalived.service"},
              {"name": "nft_hold", "kind": "cmd", "cmd": "echo nft_hold"},
              {"name": "converged", "kind": "cmd", "cmd": "echo converged"},
              {"name": "never", "kind": "cmd", "cmd": "false"}]
        lines = []
        with tempfile.TemporaryDirectory() as d:
            cfg = {"phase": "Z", "case": "B1", "node": "hostb", "out": os.path.join(d, "t.jsonl"), "limit": 15, "interval": 1.0, "milestones": ms, "run": "7", "sha": "abc"}
            got = BP.run(cfg, sh_=sh, uptime_=lambda: clock["t"], sleep=sleep, emit=lambda *a, **k: lines.append((a, k)))
            rows = [json.loads(ln) for ln in open(cfg["out"])]
        self.assertEqual(got["keepalived"], 5.0)                     # a unit: systemd's own monotonic stamp, not the poll
        self.assertEqual(got["nft_hold"], 3.0)
        self.assertEqual(got["converged"], 8.0)
        self.assertIsNone(got["never"])
        self.assertEqual([r["milestone"] for r in rows], ["probe", "keepalived", "nft_hold", "converged"])
        self.assertTrue(all(r["id"].startswith("B1.") and r["node"] == "hostb" for r in rows))
        self.assertEqual(len(lines), 4)
        self.assertTrue(all(k["console"] is False for _, k in lines))   # the probe has no job log: only the journal


class Format(unittest.TestCase):
    def test_journal_line_is_key_value_in_a_fixed_order(self):
        ln = TF.journal_line("Z", "B1.keepalived", "hostb", 12.3456, milestone="keepalived", run="321", sha="1a2b3c4d", boot="bootid")
        self.assertEqual(ln, "phase=Z id=B1.keepalived node=hostb run=321 sha=1a2b3c4d seconds=12.35 milestone=keepalived boot_id=bootid")
        r = TF.parse_journal("Nov 14 10:00:00 hostb rig-timing[12]: " + ln)
        self.assertEqual(r["seconds"], 12.35)
        self.assertEqual((r["phase"], r["id"], r["node"], r["run"], r["sha"], r["milestone"], r["boot_id"]), ("Z", "B1.keepalived", "hostb", "321", "1a2b3c4d", "keepalived", "bootid"))

    def test_values_never_break_the_format(self):
        ln = TF.journal_line("R", "R4.damped up", "hostb", 1, milestone="a b", run="x y", sha="s", boot="b")
        self.assertEqual(len(ln.split(" ")), 8)
        self.assertIn("id=R4.damped_up", ln)

    def test_defaults_come_from_the_environment(self):
        old = dict(os.environ)
        try:
            os.environ["GITHUB_RUN_NUMBER"] = "412"
            os.environ["GITHUB_SHA"] = "0123456789abcdef"
            ln = TF.journal_line("Z", "B2.ready", "hosta", 3.0, boot="b")
            self.assertIn("run=412", ln)
            self.assertIn("sha=01234567", ln)
            os.environ.pop("GITHUB_RUN_NUMBER")
            os.environ.pop("GITHUB_SHA")
            ln = TF.journal_line("Z", "B2.ready", "hosta", 3.0, boot="b")
            self.assertIn("run=unknown", ln)
            self.assertIn("sha=unknown", ln)
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_console_line_round_trips(self):
        ln = TF.console_line("Z", "B1.ready", "hostb", 12.34)
        self.assertEqual(ln, "TIMING Z.B1.ready hostb 12.3")
        self.assertEqual(TF.parse_console(ln), {"phase": "Z", "id": "B1.ready", "node": "hostb", "seconds": 12.3})
        self.assertIsNone(TF.parse_console("TEST Z.x PASS [hostb] y"))
        self.assertIsNone(TF.parse_journal("kernel: something else"))
        self.assertIsNone(TF.parse_journal("phase=Z id=x node=n seconds=abc"))


class Wiring(unittest.TestCase):
    def test_phases_agree_with_the_workflow_generator(self):
        gen = {p: n for p, n, _ in genwf.PHASES}
        for p in ("R", "Z"):
            self.assertEqual(gen[p], suite.PHASE_NODES[p])
            self.assertIn(p, [x for x, _, _ in genwf.SA_PHASES])

    def test_blocks_are_barriers_every_node_walks(self):
        for fn in (R.blocks, R.blocks_z):
            names = [b.name for b in fn()]
            self.assertEqual(len(names), len(set(names)), "block names are unique")
        self.assertEqual([b.name for b in R.blocks_z()][-4:], ["z-ref", "z-irtt-server", "z-irtt-start", "z-arm"])           # the arm block is the last: the reboot comes after the final barrier; the irtt stream starts before it
        self.assertEqual(list(R.blocks_z()[-1].funcs), ["hostb"])

    def test_phase_r_has_no_reboot_and_phase_z_has_the_guarded_one(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig", "suite_r.py")).read()
        r_part = src.split("# ================================================================== phase R")[1].split("# ================================================================== phase Z")[0]
        self.assertNotIn("systemctl reboot", r_part)
        self.assertIn(("Z", "hostb"), genwf.BOOT_REBOOTS)
        self.assertNotIn("R", {p for p, _ in genwf.BOOT_REBOOTS})

    def test_phase_z_reboot_runs_the_post_update_units_first(self):
        """Run 974: ldconfig after a package change took 8 s of the boot; Z measures a normal boot."""
        step = genwf.BOOT_REBOOT_STEP
        self.assertLess(step.index("systemctl start ldconfig.service systemd-update-done.service"), step.index("systemctl reboot"))
        self.assertNotIn("ldconfig", genwf.REBOOT_STEP)                 # phase E's reboot is unchanged

    def test_workflow_chain(self):
        wf = genwf.build()
        for job in ("z-hostb", "z1-verify", "z2-quiesce", "z2-client", "z2-arm", "z2-verify", "z2-revive", "z-clean-hosta", "r-hosta"):
            self.assertIn(f"\n  {job}:\n", wf)
        self.assertIn("needs: [z2-revive]", wf)                      # the cleanups come last: they roll the pair back after both boots
        self.assertEqual(wf.count("--unit=rig-boot-reboot"), 2)      # hostb's story job and z2-arm; phase E's own unit is untouched
        self.assertEqual(wf.count("--unit=rig-c3-reboot"), 1)
        self.assertNotIn("z-clean-hostb:\n    runs-on: rig1-hostb\n    timeout-minutes: 20\n    needs: [z-hostb", wf)

    def test_sa_workflow_has_the_chain_too(self):
        genwf.PROFILE, genwf.rigprofile.PROFILE = "sa", "sa"
        old = genwf.COORD_ADDR
        try:
            genwf.COORD_ADDR = genwf.rigprofile.load_net("sa")["nodes"]["cliw"]["ens18"].split("/")[0]
            wf = genwf.build()
        finally:
            genwf.COORD_ADDR = old
            genwf.PROFILE, genwf.rigprofile.PROFILE = "", ""
        for job in ("z1-verify", "z2-revive", "r-hosta"):
            self.assertIn(f"\n  {job}:\n", wf)
        self.assertIn("runs-on: rig-sa-b", wf)


if __name__ == "__main__":
    unittest.main()
