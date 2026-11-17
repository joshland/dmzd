# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/webbsclient.py: the form scraper and the console parsers (the rig phase J drives dmzd-webbs with them)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import webbsclient as W  # noqa: E402

PAGE = """<form method="post" action="/draft">
<input name="hostname" value="fw1"> <input type="hidden" name="csrf" value="x">
<label><input type="radio" name="topology" value="standalone"> a</label>
<label><input type="radio" name="topology" value="vip-ha" checked> b</label>
<input type="checkbox" name="dhcp" checked> <input type="checkbox" name="lan_dns">
<select name="wan_mode"><option value="static">s</option><option value="dhcp" selected>d</option></select>
<select name="wan_mac"><option value="aa:bb">first</option><option value="cc:dd">second</option></select>
<textarea name="note">hello
world</textarea><input type="submit" name="go" value="Save">
</form>"""

CONSOLE = """dmzd-webbs is listening on https://10.77.5.160:8444/
  certificate SHA-256:             %s
  one-time code:                   a1b2c3d4
  pairing code (for the other node): 9f8e7d6c
""" % ("ab" * 32)


class Scraper(unittest.TestCase):
    def test_values(self):
        v = W.form_values(PAGE)
        self.assertEqual(v["hostname"], "fw1")
        self.assertEqual(v["csrf"], "x")
        self.assertEqual(v["topology"], "vip-ha")                # the checked radio
        self.assertEqual(v["dhcp"], "on")                        # a checked checkbox
        self.assertNotIn("lan_dns", v)                           # an unchecked one is not submitted
        self.assertEqual(v["wan_mode"], "dhcp")                  # the selected option
        self.assertEqual(v["wan_mac"], "aa:bb")                  # no selected option: the first, as a browser does
        self.assertEqual(v["note"], "hello\nworld")
        self.assertNotIn("go", v)                                # a submit button is not a value


class Console(unittest.TestCase):
    def test_codes(self):
        c = W.console_codes(CONSOLE)
        self.assertEqual(c["login"], "a1b2c3d4")
        self.assertEqual(c["pair"], "9f8e7d6c")
        self.assertEqual(c["fingerprint"], "ab" * 32)
        self.assertEqual(W.listening(CONSOLE), "10.77.5.160:8444")
        self.assertEqual(W.console_codes("nothing"), {})
        self.assertEqual(W.listening("starting"), "")


if __name__ == "__main__":
    unittest.main()


import re as _re  # noqa: E402

import suite as _suite  # noqa: E402
import suite_j as J  # noqa: E402


class PhaseJ(unittest.TestCase):
    def test_the_post_carries_every_default_of_the_paired_form(self):
        """paired_post is the Python twin of pairedDefaults and pairedPost in internal/webbs: a key the Go side starts to default must be here too."""
        src = open(os.path.join(os.path.dirname(__file__), "..", "internal", "webbs", "pairpage.go")).read()
        body = src[src.index("func pairedDefaults"):src.index("return v", src.index("func pairedDefaults"))]
        go_keys = set(_re.findall(r'"([a-z0-9_]+)":', body)) - {"p_hostname"}
        macs = {"wan": "aa:aa:aa:aa:aa:01", "lan": "aa:aa:aa:aa:aa:02", "ha": "aa:aa:aa:aa:aa:03"}
        post = J.paired_post("fw2", macs, macs)
        self.assertFalse(go_keys - set(post), f"the Go defaults the rig post lacks: {sorted(go_keys - set(post))}")
        self.assertEqual(post["hostname"], "fw1")
        self.assertEqual(post["p_hostname"], "fw2")
        for k in ("wan_mac", "lan_mac", "ha_mac", "p_wan_mac", "p_lan_mac", "p_ha_mac"):
            self.assertIn(k, post)

    def test_wiring(self):
        self.assertEqual(_suite.PHASE_NODES["J"], ["hosta", "hostb", "cliw"])
        names = [b.name for b in J.blocks()]
        self.assertEqual(len(names), len(set(names)))
        for b in J.blocks():
            for node in b.funcs:
                self.assertIn(node, _suite.PHASE_NODES["J"])
        self.assertIs(_suite.load_phase("J"), J)
