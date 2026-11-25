# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/provision_flow.py: the pure parts (the rig runs the rest on a rig 1b node)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "rig"))
import provision_flow as P  # noqa: E402

CFG = """schema_version: 2
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp, ssh]
  lan_to_local: [ssh, icmp, api]
"""


class UnconfirmedApply(unittest.TestCase):
    """P1.RCLI63.* (M2 checklist: R-CLI-63, an apply without a confirm reverts and says so)."""

    def test_without_wan_ssh(self):
        for text, want in (
            (CFG, CFG.replace("wan_to_local: [icmp, ssh]", "wan_to_local: [icmp]")),
            (CFG.replace("[icmp, ssh]", "[ icmp ,ssh ]"), CFG.replace("wan_to_local: [icmp, ssh]", "wan_to_local: [icmp]")),
            (CFG.replace("[icmp, ssh]", "[icmp]"), None),                 # nothing to take off
            (CFG.replace("[icmp, ssh]", "[ssh, icmp]"), None),            # another order is not this flow's text: the check says so instead of guessing
        ):
            with self.subTest(text=text.splitlines()[3]):
                self.assertEqual(P.without_wan_ssh(text), want)
        self.assertIn("lan_to_local: [ssh, icmp, api]", P.without_wan_ssh(CFG))   # the LAN's ssh stays

    def test_announced(self):
        for out, want in (
            ("changed: nftables\napplied through the daemon; it rolls back at 14:03:07 unless confirmed: dmzctl confirm\n", "14:03:07"),
            ("applied through the daemon\n", ""),
            ("", ""),
            (None, ""),
        ):
            with self.subTest(out=out):
                self.assertEqual(P.announced(out), want)

    def test_the_apply_text_and_the_rollback_text_are_what_the_product_prints(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        daemon = open(os.path.join(root, "internal", "cli", "daemon.go")).read()
        self.assertIn('"applied through the daemon; it rolls back at %s unless confirmed: dmzctl confirm\\n"', daemon)
        manager = open(os.path.join(root, "internal", "apply", "manager.go")).read()
        self.assertIn('"rolling back: %s\\n"', manager)
        self.assertIn('m.rollback(ctx, "the apply was not confirmed in time")', manager)
        self.assertEqual(P.ROLLBACK_SAID, "rolling back: " + "the apply was not confirmed in time")

    def test_it_runs_after_provision_off_and_never_confirms(self):
        t = open(P.__file__).read()
        ok_body = t[t.index("def scenario_ok"):t.index("def scenario_unconfirmed")]
        self.assertLess(ok_body.index('"P1.off"'), ok_body.index("scenario_unconfirmed()"))
        body = t[t.index("def scenario_unconfirmed"):t.index("\ndef run():")]
        self.assertNotIn("confirm\"", body.replace("unless confirmed", ""))
        self.assertNotIn("dmzctl confirm", body)
        self.assertIn("--window", body)


NFT = """table inet dmz {
	set ssh4_src { type ipv4_addr; flags dynamic; elements = { 10.0.0.5 limit rate over 10/minute burst 5 packets } }
	chain input {
		iifname "wan0" tcp dport 22 accept comment "wan ssh"
		counter packets 12 bytes 900 accept comment "lan ssh"
		iifname "wan0" tcp dport 22 accept comment "wan ssh"
	}
}
"""


class Reboot(unittest.TestCase):
    """P3 and R1.* (M2 checklist: a reboot after the confirm; the box comes back reachable with the configuration)."""

    def test_rule_comments_ignore_counters_and_set_elements(self):
        self.assertEqual(P.rule_comments(NFT), ["lan ssh", "wan ssh"])
        other = NFT.replace("packets 12 bytes 900", "packets 99 bytes 7000").replace("10.0.0.5", "10.9.9.9")
        self.assertEqual(P.rule_comments(other), P.rule_comments(NFT))
        self.assertEqual(P.rule_comments(""), [])
        self.assertEqual(P.rule_comments(None), [])

    def test_wan_kept(self):
        orig = {"addrs": ["10.77.5.181/24"], "default": [("10.77.5.1", "ens18")]}
        for now, want in (
            ({"addrs": ["10.77.5.181/24"], "default": [("10.77.5.1", "wan0")]}, True),
            ({"addrs": ["10.77.5.181/24"], "default": [("10.77.5.1", "ens18")]}, False),     # not on wan0: the rename did not hold
            ({"addrs": ["10.77.5.181/24"], "default": []}, False),                           # the lost default route
            ({"addrs": ["10.77.5.99/24"], "default": [("10.77.5.1", "wan0")]}, False),
            ({"addrs": ["10.77.5.181/24"], "default": [("10.77.5.254", "wan0")]}, False),
        ):
            with self.subTest(now=now):
                self.assertEqual(P.wan_kept(orig, now), want)
        self.assertFalse(P.wan_kept({"addrs": [], "default": []}, {"addrs": [], "default": []}))

    def test_reboot_units(self):
        u = P.reboot_units("/x/m2", 25)
        check = u["/etc/systemd/system/rig-reboot-check.service"]
        self.assertIn("ExecStart=/usr/bin/python3 -u /x/m2/provision_flow.py after-reboot", check)
        self.assertIn("After=network-online.target dmzd.service", check)
        self.assertIn("Type=oneshot", check)
        self.assertIn("WantedBy=multi-user.target", check)
        self.assertIn("OnBootSec=25min", u["/etc/systemd/system/rig-reboot-backstop.timer"])
        self.assertIn(f"ExecStart=/bin/sh {P.BACKSTOP_SCRIPT}", u["/etc/systemd/system/rig-reboot-backstop.service"])

    def test_backstop_script_restores_then_disarms_and_is_valid_shell(self):
        import subprocess
        import tempfile
        st = {"resolved_active": "active", "resolved_enabled": "enabled", "dnsmasq_installed": False, "dnsmasq_enabled": "disabled",
              "dmzd_active": "inactive", "resolv_link": "/run/systemd/resolve/stub-resolv.conf", "resolved_sockets": {}}
        text = P.backstop_script(st, ["systemd-resolved.service", "dnsmasq.service"])
        lines = text.splitlines()
        self.assertEqual(lines[0], "#!/bin/sh")
        self.assertEqual(lines[-1], "exit 0")
        self.assertEqual(text.count("exit 0"), 1)
        self.assertLess(text.index("dmzctl provision off"), text.index("takeover-rollback.sh"))
        self.assertLess(text.index("takeover-rollback.sh"), text.index("systemctl unmask dnsmasq.service systemd-resolved.service"))
        self.assertLess(text.index("systemctl disable --now dmzd.service"), text.index("systemctl disable rig-reboot-check.service rig-reboot-backstop.timer"))
        self.assertIn("rm -f /etc/systemd/system/rig-reboot-backstop.service /etc/systemd/system/rig-reboot-backstop.timer "
                      "/etc/systemd/system/rig-reboot-check.service", text)
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
            fh.write(text)
        self.addCleanup(os.remove, fh.name)
        self.assertEqual(subprocess.run(["sh", "-n", fh.name]).returncode, 0)
        self.assertNotIn("systemctl unmask  ", P.backstop_script(st, []))

    def test_parse_results_and_finished(self):
        text = ("TEST R1.rebooted PASS a new boot\nnoise\nTEST R1.ruleset FAIL rc=1\nTEST R1.end.reachable PASS restored\n")
        self.assertEqual(P.parse_results(text), [("R1.rebooted", "PASS"), ("R1.ruleset", "FAIL"), ("R1.end.reachable", "PASS")])
        for t, want in ((text, True), ("TEST R1.rebooted PASS x\n", False), ("TEST R1.armed FAIL nothing\n", True), ("", False), (None, False)):
            with self.subTest(t=t):
                self.assertEqual(P.finished(t), want)

    def test_p3_only_after_everything_passed_and_the_cleanup_waits_for_the_boot(self):
        t = open(P.__file__).read()
        run = t[t.index("\ndef run():"):t.index("\ndef main(")]
        self.assertIn('os.environ.get("RIG_REBOOT", "no") == "yes"', run)
        self.assertLess(run.index('any(r == "FAIL" for _, r in T.results)'), run.index("reboot_arm(st, orig, target)"))
        self.assertIn("if not armed:", run[run.index("finally:"):])
        arm = t[t.index("def reboot_arm"):t.index("def after_reboot")]
        self.assertLess(arm.index('"P3.armed"'), arm.index("systemctl\", \"reboot\""))   # the boot-time units first, then the reboot
        after = t[t.index("def after_reboot"):t.index("def reboot_report")]
        for tid in ("R1.rebooted", "R1.reachable", "R1.names", "R1.dmzd", "R1.ruleset", "R1.confirmed", "R1.end.reachable"):
            self.assertIn(f'"{tid}"', after)
        self.assertLess(after.index("finally:"), after.index("provision_off_and_rollback(st)"))


if __name__ == "__main__":
    unittest.main()
