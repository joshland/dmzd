# SPDX-License-Identifier: GPL-2.0-only
"""tools/zig_ref.py: which release it picks from index.json and what it refuses."""
import importlib.util
import os
import unittest

_p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "zig_ref.py")
_s = importlib.util.spec_from_file_location("zig_ref", _p)
zr = importlib.util.module_from_spec(_s)
_s.loader.exec_module(zr)

SHA = "a" * 64


def entry(v, src=True):
    e = {"date": "2026-01-01"}
    if src:
        e["src"] = {"tarball": "https://ziglang.org/download/%s/zig-%s.tar.xz" % (v, v), "shasum": SHA, "size": "1"}
    return e


INDEX = {"master": entry("0.99.0-dev"), "0.9.1": entry("0.9.1"), "0.17.1": entry("0.17.1"), "0.17.0": entry("0.17.0"), "0.18.0": entry("0.18.0", src=False), "0.10.0": entry("0.10.0")}


class Pick(unittest.TestCase):
    def test_latest_ignores_master_and_numeric_order(self):
        self.assertEqual(zr.pick(INDEX)[0], "0.17.1")  # 0.17.1 beats 0.9.1 numerically; 0.18.0 has no src; master is skipped

    def test_explicit_version(self):
        v, url, sha = zr.pick(INDEX, "0.10.0")
        self.assertEqual((v, sha), ("0.10.0", SHA))
        self.assertTrue(url.endswith("zig-0.10.0.tar.xz"))

    def test_missing_or_bad_entries_refused(self):
        for bad in ("0.18.0", "1.0.0"):
            with self.assertRaises(SystemExit):
                zr.pick(INDEX, bad)
        with self.assertRaises(SystemExit):
            zr.pick({"0.1.0": {"src": {"tarball": "http://x/y", "shasum": SHA}}}, "0.1.0")
        with self.assertRaises(SystemExit):
            zr.pick({"0.1.0": {"src": {"tarball": "https://x/y", "shasum": "zz"}}}, "0.1.0")


if __name__ == "__main__":
    unittest.main()
