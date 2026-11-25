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


if __name__ == "__main__":
    unittest.main()
