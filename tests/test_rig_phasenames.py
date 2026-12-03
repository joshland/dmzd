import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))
import phasenames as pn


class PhaseNames(unittest.TestCase):
    def test_names_and_letters_are_unique(self):
        letters = [l for l, _, _ in pn.PHASES]
        names = [n for _, n, _ in pn.PHASES]
        self.assertEqual(len(letters), len(set(letters)))
        self.assertEqual(len(names), len(set(names)))
        self.assertFalse(set(n.upper() for n in names) & set(letters), "a name must not look like a letter")

    def test_resolve_suite(self):
        r = pn.resolve_suite
        self.assertEqual(r("phases: ha vpn; he: off"), "phases: B C; he: off")
        self.assertEqual(r("phases: ha C mesh"), "phases: B C M")
        self.assertEqual(r("phases: soak; stress: vip; minutes: 120"), "phases: S; stress: vip; minutes: 120")
        self.assertEqual(r("phases: A V; only core: apply clients"), "phases: A V; only A: apply clients")
        self.assertEqual(r("phases: witness ipsec"), "phases: WT IP")
        self.assertEqual(r(None), None)
        self.assertEqual(r("phases: B C"), "phases: B C")

    def test_every_phase_the_suite_knows_has_a_name(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig", "suite.py")).read()
        import re
        known = set(re.findall(r'phase == "([A-Z]{1,2})"', src))
        missing = known - {l for l, _, _ in pn.PHASES}
        self.assertFalse(missing, "phases with no short name: %s" % sorted(missing))


if __name__ == "__main__":
    unittest.main()
