# SPDX-License-Identifier: GPL-2.0-only
"""The tuning campaign: the SUITE option, the generated config, the catalogue ranges, tools/perf_compare.py."""
import os
import re
import sys
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import perftune  # noqa: E402
import perf_compare  # noqa: E402


class Option(unittest.TestCase):
    def test_parse(self):
        for text, want in [
            ("phases: P Q\n", []),
            ("sysctl: base\n", []),
            ("sysctl: backlog\n", [("backlog", 1)]),
            ("phases: P\nsysctl: conntrack-hi buffers\n", [("conntrack", 2), ("buffers", 1)]),
            ("SYSCTL: nic-queues-hi", [("nic-queues", 2)]),
        ]:
            self.assertEqual(perftune.parse(text), want, text)

    def test_unknown(self):
        with self.assertRaises(perftune.OptionError):
            perftune.parse("sysctl: ipv4-fwd\n")

    def test_config(self):
        cfg = perftune.apply({"performance": {"queues": 4}}, perftune.parse("sysctl: backlog conntrack-hi"), 4)
        t = cfg["sysctl"]["tuning"]
        self.assertEqual(t["net.core.netdev_max_backlog"], 16000)
        self.assertEqual(t["net.netfilter.nf_conntrack_max"], 1048576)
        self.assertEqual(cfg["performance"]["queues"], 4)

    def test_base_unchanged(self):
        self.assertEqual(perftune.apply({"a": 1}, [], 4), {"a": 1})

    def test_queues(self):
        cfg = perftune.apply({"performance": {"queues": 4}}, perftune.parse("sysctl: nic-queues-hi"), 4)
        self.assertEqual(cfg["performance"]["queues"], 1)
        self.assertNotIn("sysctl", cfg)

    def test_later_wins(self):
        self.assertEqual(perftune.tuning([("buffers", 1), ("buffers", 2)])["net.core.rmem_max"], 16777216)

    def test_label_and_readback(self):
        self.assertEqual(perftune.label(perftune.parse("sysctl: backlog-hi")), "backlog-hi")
        self.assertEqual(perftune.label([]), "base")
        self.assertIn("net.core.rmem_max=212992", perftune.readback_line("base", {"net.core.rmem_max": "212992"}))

    def test_values_in_catalogue_ranges(self):
        src = open(os.path.join(ROOT, "internal", "sysctl", "catalogue.go")).read()
        for fam in perftune.FAMILIES.values():
            for key, vals in fam.get("sysctl", {}).items():
                m = re.search(r'Key: "%s",[^\n]*Min: (\d+), Max: (\d+)' % re.escape(key), src)
                self.assertTrue(m, key + " not an Int key of the catalogue")
                for v in vals:
                    self.assertTrue(int(m.group(1)) <= v <= int(m.group(2)), f"{key}={v}")


BASE = """## Flows
| Phase | Flow | Mbit/s | Retransmits |
|---|---|---|---|
| P | cli1-cli2 | 650 | 10000 |
| P | **sum of six flows** | 4620 | |

## CPU busy
| Phase | Node | Busy % |
|---|---|---|
| P | hosta | 90.0 |

## Tuning
family=base net.core.rmem_max=212992
"""
CAND = BASE.replace("650", "720").replace("10000", "9000").replace("90.0", "80.0").replace("family=base", "family=buffers").replace("212992", "4194304")
REPEAT = BASE.replace("650", "640")


class Compare(unittest.TestCase):
    def test_parse(self):
        m, t, f = perf_compare.parse(BASE)
        self.assertEqual(m["P cli1-cli2 Mbit/s"], (650.0, 1))
        self.assertEqual(m["P cli1-cli2 retransmits"], (10000.0, -1))
        self.assertEqual(m["P hosta"] if "P hosta" in m else m["P cpu hosta"], (90.0, -1))
        self.assertEqual((t, f), ({"net.core.rmem_max": "212992"}, "base"))

    def test_run90_format(self):
        m, _, _ = perf_compare.parse(open(os.path.join(ROOT, "docs", "ci", "perf-results", "run-90.md")).read())
        self.assertEqual(m["P cli1-cli2 Mbit/s"][0], 650.0)
        self.assertEqual(m["P cli1-cli2 retransmits"][0], 10273.0)
        self.assertEqual(m["P cpu hosta"][0], 91.3)

    def test_verdicts(self):
        b, c, r = (perf_compare.parse(x)[0] for x in (BASE, CAND, REPEAT))
        rows = {x[0]: x for x in perf_compare.compare(b, c)}
        self.assertEqual(rows["P cli1-cli2 Mbit/s"][5], "better")
        self.assertEqual(rows["P cli1-cli2 retransmits"][5], "better")
        self.assertEqual(rows["P cpu hosta"][5], "better")
        # a repeat spread of 1.5 % stays under the 5 % default; a 20 % spread raises the noise floor
        self.assertEqual(perf_compare.compare(b, c, r)[0][4], 5.0)
        wide = {"P cli1-cli2 Mbit/s": (520.0, 1)}
        row = [x for x in perf_compare.compare(b, c, wide) if x[0] == "P cli1-cli2 Mbit/s"][0]
        self.assertEqual(row[4], 20.0)
        self.assertEqual(row[5], "noise")      # +10.8 % inside 20 %

    def test_worse(self):
        rows = perf_compare.compare({"x": (100.0, 1)}, {"x": (80.0, 1)})
        self.assertEqual(rows[0][5], "worse")


if __name__ == "__main__":
    unittest.main()
