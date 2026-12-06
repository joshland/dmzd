# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/takeover_flow.py: the pure parts (the rig runs the rest on rig 1b's hosta-2)."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "rig"))
import takeover_flow as F  # noqa: E402

SS = '''udp   UNCONN 0      0            0.0.0.0:53        0.0.0.0:*    users:(("dnsmasq",pid=812,fd=4))
tcp   LISTEN 0      32           0.0.0.0:53        0.0.0.0:*    users:(("dnsmasq",pid=812,fd=5))
udp   UNCONN 0      0         127.0.0.53%lo:53     0.0.0.0:*    users:(("systemd-resolve",pid=300,fd=13))
udp   UNCONN 0      0               [::]:53           [::]:*
'''
DRAFT = '''schema_version: 1
hostname: hosta-2
wan:
  match: {mac: "bc:24:11:00:00:18"}
  name: wan0              # the interface ens18 is renamed to this
  mode: gateway
  address: 10.77.5.180/24
lan:
  match: {mac: "bc:24:11:00:00:19"}
  name: lan0              # the interface ens19 is renamed to this
  address: 192.168.18.11/24
  dhcp: {range: "192.168.18.100 - 192.168.18.199"}
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
'''


class Parts(unittest.TestCase):
    def test_parse_ss(self):
        ls = F.parse_ss(SS)
        self.assertEqual(len(ls), 4)
        self.assertEqual(ls[0], {"proto": "udp", "local": "0.0.0.0:53", "procs": [("dnsmasq", 812)]})
        self.assertEqual(ls[3]["procs"], [])
        self.assertEqual(F.holders(SS), ["dnsmasq", "systemd-resolve"])
        self.assertEqual(F.holders(""), [])

    def test_edit_draft_keeps_names_ssh_and_turns_dhcp_off(self):
        t, notes = F.edit_draft(DRAFT)
        self.assertIn("name: ens18", t)
        self.assertIn("name: ens19", t)
        self.assertNotIn("name: wan0", t)
        self.assertNotIn("name: lan0", t)
        self.assertIn("wan_to_local: [icmp, ssh]", t)
        self.assertIn("dhcp: {enabled: false}", t)
        self.assertEqual(len(notes), 3)
        self.assertEqual(F.edit_draft(t)[0], t)           # idempotent

    def test_edit_draft_enables_dns(self):
        t, notes = F.edit_draft(DRAFT + "dns: {enabled: false}\n")
        self.assertFalse(F.dns_off(t))
        self.assertIn("dns enabled", notes)
        self.assertFalse(F.dns_off(DRAFT))

    def test_record_and_restore(self):
        answers = {"systemctl is-active systemd-resolved": "active", "systemctl is-enabled systemd-resolved": "enabled",
                   "systemctl is-enabled dnsmasq": "not-found", "systemctl is-active dmzd": "inactive",
                   "readlink /etc/resolv.conf": "../run/systemd/resolve/stub-resolv.conf"}

        def probe(c):
            if c in ("pacman -Q dnsmasq", "systemctl cat NetworkManager.service"):
                return 1, ""
            return 0, answers.get(c, "")
        st = F.record_state(probe)
        self.assertFalse(st["dnsmasq_installed"])
        self.assertEqual(st["resolved_enabled"], "enabled")
        j = "\n".join(F.restore_commands(json.loads(json.dumps(st))))
        self.assertIn("pacman -R --noconfirm dnsmasq", j)
        self.assertIn("ln -s '../run/systemd/resolve/stub-resolv.conf' /etc/resolv.conf", j)
        self.assertIn("systemctl enable systemd-resolved", j)
        self.assertIn("systemctl restart systemd-resolved", j)
        self.assertIn("systemctl disable --now dmzd", j)
        self.assertLess(j.index("disable --now dnsmasq"), j.index("restart systemd-resolved"))   # free port 53 before the stub returns

    def test_restore_keeps_a_masked_resolved_masked_and_dnsmasq_if_it_was_there(self):
        j = "\n".join(F.restore_commands({"resolved_enabled": "masked", "dnsmasq_installed": True, "dnsmasq_enabled": "enabled", "dmzd_active": "active"}))
        self.assertIn("systemctl mask systemd-resolved", j)
        self.assertNotIn("pacman -R", j)
        self.assertIn("systemctl enable dnsmasq", j)
        self.assertNotIn("disable --now dmzd", j)

    def test_safety_script_is_valid_shell_and_restores_in_order(self):
        s = F.safety_script({"resolved_enabled": "enabled", "resolved_active": "active", "dnsmasq_installed": False, "dmzd_active": "inactive", "resolv_link": ""})
        r = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for w in ("/usr/lib/dmz/takeover-rollback.sh", "/etc/dmz/gateway.yml", "/var/lib/dmz/managed", "dmz-takeover-run.service", "/usr/bin/$b.pkg"):
            self.assertIn(w, s)
        self.assertLess(s.index("takeover-rollback.sh"), s.index("rm -f /etc/dmz/gateway.yml"))

    def test_net_snapshot(self):
        addr = json.dumps([{"ifname": "ens18", "addr_info": [{"family": "inet", "local": "10.77.5.180", "prefixlen": 24},
                                                             {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]}])
        rt = json.dumps([{"dst": "default", "gateway": "10.77.5.1", "dev": "ens18"}])
        s = F.net_snapshot(addr, rt)
        self.assertEqual(s, {"addrs": ["10.77.5.180/24"], "default": [("10.77.5.1", "ens18")]})
        self.assertTrue(F.same_net(s, F.net_snapshot(addr, rt)))
        self.assertFalse(F.same_net(s, F.net_snapshot(addr, "[]")))
        # run 1293: a default on the LAN link (a lease from rig 1's Kea on the shared segment) is not the management path
        lan = json.dumps([{"dst": "default", "gateway": "10.77.5.1", "dev": "ens18"}, {"dst": "default", "gateway": "192.168.17.1", "dev": "ens19"}])
        self.assertTrue(F.same_net(s, F.net_snapshot(addr, lan)))
        self.assertFalse(F.same_net(s, F.net_snapshot(addr, json.dumps([{"dst": "default", "gateway": "192.168.17.1", "dev": "ens19"}]))))

    def test_cmd_detail_keeps_the_last_300_chars(self):
        d = F.cmd_detail(["a", "b"], 3, "x" * 1000 + "END")
        self.assertIn("rc=3", d)
        self.assertTrue(d.endswith("END'"))
        self.assertLess(len(d), 400)

UF = """systemd-resolved-monitor.socket disabled enabled
systemd-resolved-varlink.socket disabled enabled
systemd-resolved.service        enabled  enabled
"""
STUB = 'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=347,fd=13))\n'


class FakeSh:
    """A fake sh: `held` is how many ss looks still show the stub; masking (when mask_frees) ends it."""

    def __init__(self, held, mask_frees=True, unit_files=UF):
        self.held, self.mask_frees, self.unit_files, self.cmds, self.masked = held, mask_frees, unit_files, [], False

    def __call__(self, c, t=60):
        self.cmds.append(c)
        if c.startswith("systemctl list-unit-files"):
            return 0, self.unit_files
        if c.startswith("systemctl mask --runtime"):
            self.masked = True
            return 0, ""
        if c.startswith("ss "):
            if self.masked and self.mask_frees:
                return 0, ""
            if self.held > 0:
                self.held -= 1
                return 0, STUB
            return 0, ""
        if c.startswith("systemctl list-units"):
            return 0, "systemd-resolved.service loaded inactive dead"
        return 0, ""


class FreeStub(unittest.TestCase):
    def test_sockets_stop_before_the_service_and_only_those_that_exist(self):
        f = FakeSh(held=1)
        freed, d = F.free_resolved_stub(f, lambda s: None)
        self.assertTrue(freed)
        stops = [c for c in f.cmds if c.startswith("systemctl stop")]
        self.assertEqual(stops, ["systemctl stop systemd-resolved-monitor.socket systemd-resolved-varlink.socket", "systemctl stop systemd-resolved.service"])
        self.assertNotIn("systemd-resolved.socket", " ".join(stops))   # not in list-unit-files: not touched
        self.assertFalse(any(c.startswith("systemctl mask") for c in f.cmds))
        self.assertIn("pid_before=[347]", d)
        self.assertIn("pid_after=[]", d)
        self.assertIn("systemd-resolved.service loaded inactive dead", d)
        self.assertIn("rc=0", d)

    def test_a_stub_that_stays_held_triggers_the_runtime_mask(self):
        f = FakeSh(held=99)
        freed, d = F.free_resolved_stub(f, lambda s: None)
        self.assertTrue(freed)
        self.assertIn("masked_runtime=True", d)
        i = [c for c in f.cmds if c.startswith("systemctl mask --runtime")]
        self.assertEqual(i, ["systemctl mask --runtime systemd-resolved-monitor.socket systemd-resolved-varlink.socket systemd-resolved.service"])
        self.assertEqual(len([c for c in f.cmds if c == "systemctl stop systemd-resolved.service"]), 2)

    def test_still_held_after_the_mask_is_reported_with_evidence(self):
        f = FakeSh(held=999, mask_frees=False)
        freed, d = F.free_resolved_stub(f, lambda s: None)
        self.assertFalse(freed)
        self.assertIn("pid_after=[347]", d)
        self.assertIn("freed=False", d)

    def test_no_resolved_sockets_means_only_the_service_is_stopped(self):
        f = FakeSh(held=0, unit_files="systemd-resolved.service enabled enabled\n")
        freed, _ = F.free_resolved_stub(f, lambda s: None)
        self.assertTrue(freed)
        self.assertEqual([c for c in f.cmds if c.startswith("systemctl stop")], ["systemctl stop systemd-resolved.service"])

    def test_state_record_and_restore_carry_the_sockets(self):
        def probe(c):
            if c.startswith("systemctl list-unit-files"):
                return 0, UF
            if c.startswith("systemctl is-active systemd-resolved-"):
                return 0, "active"
            if c.startswith("systemctl is-enabled systemd-resolved-"):
                return 0, "enabled"
            if c.startswith("systemctl is-active systemd-resolved"):
                return 0, "active"
            if c.startswith("systemctl is-enabled systemd-resolved"):
                return 0, "enabled"
            if c == "pacman -Q dnsmasq":
                return 1, ""
            return 0, ""
        st = F.record_state(probe)
        self.assertEqual(sorted(st["resolved_sockets"]), ["systemd-resolved-monitor.socket", "systemd-resolved-varlink.socket"])
        self.assertEqual(st["resolved_sockets"]["systemd-resolved-varlink.socket"], {"active": "active", "enabled": "enabled"})
        st = json.loads(json.dumps(st))
        cmds = F.restore_commands(st)
        j = "\n".join(cmds)
        self.assertIn("systemctl unmask --runtime systemd-resolved-varlink.socket", j)
        self.assertIn("systemctl start systemd-resolved-varlink.socket", j)
        self.assertIn("systemctl enable systemd-resolved-monitor.socket", j)
        self.assertLess(j.index("start systemd-resolved-varlink.socket"), j.index("restart systemd-resolved"))
        s = F.safety_script(st)
        r = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("systemctl start systemd-resolved-monitor.socket", s)

    def test_parse_unit_files(self):
        self.assertEqual(F.parse_unit_files(UF)["systemd-resolved.service"], "enabled")
        self.assertEqual(F.parse_unit_files(""), {})

    def test_stub_pre_ok(self):
        ss = 'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=347,fd=13))\n'
        self.assertTrue(F.stub_pre_ok({"resolved_active": "active"}, ss, True, "/run/systemd/resolve/stub-resolv.conf"))
        self.assertFalse(F.stub_pre_ok({"resolved_active": "inactive"}, ss, True, "/run/systemd/resolve/stub-resolv.conf"))
        self.assertFalse(F.stub_pre_ok({"resolved_active": "active"}, ss, False, "/etc/resolv.conf"))

HA_CFG = """schema_version: 2
ha:
  enabled: true
  peer: 192.168.255.2
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: "/etc/dmz/ha/sync.key"
  preempt: true
wan:
  address: 203.0.113.1/29
"""


class SecretRefusal(unittest.TestCase):
    """T0 (M2 checklist: the refusal of a takeover whose secret file is missing, the 2026-11-21 incident; R-CLI-52 F1)."""

    def test_absent_secrets_rewrites_only_the_two_ha_secret_keys(self):
        t, paths = F.absent_secrets(HA_CFG, tag="x")
        self.assertEqual(paths, ["/etc/dmz/ha/x-auth-pass", "/etc/dmz/ha/x-sync-key"])
        self.assertIn("  auth_pass_file: /etc/dmz/ha/x-auth-pass\n", t)
        self.assertIn("  sync_key_file: /etc/dmz/ha/x-sync-key\n", t)
        self.assertNotIn("vrrp.secret", t)
        self.assertNotIn("sync.key", t)
        self.assertEqual(t.replace("/etc/dmz/ha/x-auth-pass", "").replace("/etc/dmz/ha/x-sync-key", ""),
                         HA_CFG.replace("/etc/dmz/ha/vrrp.secret", "").replace('"/etc/dmz/ha/sync.key"', ""))
        self.assertEqual(F.absent_secrets("wan:\n  address: dhcp\n"), ("wan:\n  address: dhcp\n", []))

    def test_secret_refused(self):
        paths = ["/etc/dmz/ha/a", "/etc/dmz/ha/b"]
        good = "dmzctl: the takeover was not started, nothing was changed. Fix first:\n  secret /etc/dmz/ha/a: missing\n  secret /etc/dmz/ha/b: missing"
        for rc, out, want in (
            (1, good, True),
            (0, good, False),                                           # accepted: the incident itself
            (1, "the takeover was not started. secret /etc/dmz/ha/a /etc/dmz/ha/b", False),   # does not say nothing changed
            (1, good.replace("/etc/dmz/ha/b", "/etc/dmz/ha/c"), False),  # one file not named
        ):
            with self.subTest(rc=rc, out=out[:60]):
                self.assertEqual(F.secret_refused(rc, out, paths)[0], want)

    def test_diff_states(self):
        for before, after, want in (
            ({"a": "1", "b": "x"}, {"a": "1", "b": "x"}, []),
            ({"a": "1"}, {"a": "2"}, ["a: '1' -> '2'"]),
            ({"a": "1"}, {"a": "1", "c": "new"}, ["c: None -> 'new'"]),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(F.diff_states(before, after), want)

    def test_t0_runs_before_t1_and_checks_before_it_takes_over(self):
        t = open(F.__file__).read()
        run = t[t.index("\ndef run():"):]
        self.assertLess(run.index("scenario_secret()"), run.index("scenario(st, orig, target)"))
        self.assertLess(run.index("arm_safety(st)"), run.index("scenario_secret()"))   # the safety net is armed first
        body = t[t.index("def scenario_secret"):t.index("def make_config")]
        self.assertLess(body.index('"T0.check"'), body.index('"host", "takeover"'))     # no takeover unless host check names the files
        self.assertIn('"T0.refused"', body)



if __name__ == "__main__":
    unittest.main()
