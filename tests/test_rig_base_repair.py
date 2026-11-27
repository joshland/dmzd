"""rig-sa base repair (run 912): leftover dmzd networkd files go, a file on the runner's NIC stays."""
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))

import suitelib as L  # noqa: E402


class Rec:
    def __init__(self):
        self.lines = []

    def rec(self, tid, status, text):
        self.lines.append((tid, status, text))
        return status == "PASS"


class DropDmzNetfiles(unittest.TestCase):
    def test_drops_dmz_files_but_never_one_on_ens18(self):
        cases = {
            "05-dmz-tunnel-he-wan0.netdev": ("[NetDev]\nName=he-wan0\nKind=sit\n", False),
            "20-dmz-vh-remote.network": ("[Match]\nName=vh-remote\n", False),
            "10-dmz-wan.network": ("[Match]\nName=ens18\n[Network]\nDHCP=yes\n", True),
            "10-dmz-wan2.network": ("[Match]\n Name = eth0 ens18\n", True),
        }
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, (body, _) in cases.items():
                p = os.path.join(d, name)
                with open(p, "w") as fh:
                    fh.write(body)
                paths.append(p)
            dut = object.__new__(L.DUT)
            dut.t = Rec()
            with mock.patch.object(L, "sh", return_value=(0, "")) as sh:
                dut.drop_dmz_netfiles(paths)
            for name, (_, keep) in cases.items():
                self.assertEqual(os.path.exists(os.path.join(d, name)), keep, name)
            sh.assert_called_once_with("networkctl reload")
            tid, status, text = dut.t.lines[0]
            self.assertEqual((tid, status), ("dut.base-repaired", "PASS"))
            self.assertIn("removed 2", text)

    def test_nothing_to_drop_reloads_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "10-dmz-wan.network")
            with open(p, "w") as fh:
                fh.write("[Match]\nName=ens18\n")
            dut = object.__new__(L.DUT)
            dut.t = Rec()
            with mock.patch.object(L, "sh", return_value=(0, "")) as sh:
                dut.drop_dmz_netfiles([p])
            sh.assert_not_called()
            self.assertEqual(dut.t.lines, [])
            self.assertTrue(os.path.exists(p))


if __name__ == "__main__":
    unittest.main()
