# SPDX-License-Identifier: GPL-2.0-only
"""tools/alloy-forgejo.sh: ships the Forgejo server's logs (forgejo, postgresql, valkey, caddy) to Loki, as its own managed file beside the rig's block."""
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "alloy-forgejo.sh")
URL = "http://10.77.1.250:3100"


def run(*a):
    return subprocess.run(["bash", SCRIPT, "--no-systemd", *a], capture_output=True, text=True, timeout=60)


class AlloyForgejo(unittest.TestCase):
    def test_block_names_the_host_the_four_services_and_their_files(self):
        r = run("--print")
        self.assertEqual(r.returncode, 0, r.stderr)
        for want in ('host = "git.ashbyte.com"', 'env = "forge"', 'action        = "keep"', 'replacement   = "forgejo"', 'replacement   = "postgresql"',
                     'replacement   = "valkey"', 'replacement   = "caddy"', "/var/log/caddy/*.log", "/var/lib/forgejo/log/*.log", "BEGIN dmz-forge", "END dmz-forge"):
            self.assertIn(want, r.stdout)
        self.assertNotIn("dmz-rig", r.stdout, "it must not share names with the rig's block")

    def test_no_files_ships_the_journal_only(self):
        self.assertNotIn("local.file_match", run("--print", "--no-files").stdout)

    def test_values_that_could_break_the_config_are_refused(self):
        for bad in (("--host", 'a"b'), ("--units", 'x"y'), ("--logfile", "caddy=/var/log/a b"), ("--logfile", "noservice"), ("--max-age", "soon"), ("--loki-url", "ftp://x")):
            r = run("--print", *bad)
            self.assertEqual(r.returncode, 2, f"{bad}: {r.stdout}{r.stderr}")

    def test_apply_needs_a_loki_url_and_is_idempotent_and_removable(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "dmz-forge.alloy")
            r = run("--apply", "--config", cfg)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(cfg))
            self.assertEqual(run("--loki-url", URL, "--config", cfg).returncode, 0)
            self.assertFalse(os.path.exists(cfg), "review changes nothing")
            self.assertEqual(run("--loki-url", URL, "--apply", "--config", cfg).returncode, 0)
            text = open(cfg).read()
            self.assertIn(URL + "/loki/api/v1/push", text, "a bare URL gets the push path")
            self.assertIn("up to date", run("--loki-url", URL, "--apply", "--config", cfg).stdout)
            self.assertEqual(run("--remove", "--apply", "--config", cfg).returncode, 0)
            self.assertFalse(os.path.exists(cfg))

    def test_a_file_that_is_not_ours_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "dmz-forge.alloy")
            open(cfg, "w").write("// somebody else's\n")
            r = run("--loki-url", URL, "--apply", "--config", cfg)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(open(cfg).read(), "// somebody else's\n")

    def test_install_upstream_runs_alloy_add_then_drops_its_rig_block(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "alloy-add.sh")
            log = os.path.join(d, "log")
            open(fake, "w").write(f'#!/bin/bash\necho "$@" >> {log}\n')
            cfg = os.path.join(d, "dmz-forge.alloy")
            r = run("--install-upstream", "--alloy-add", fake, "--loki-url", URL, "--apply", "--config", cfg)
            self.assertEqual(r.returncode, 0, r.stderr)
            args = open(log).read()
            for want in ("--any-host", "--host git.ashbyte.com", "--no-files", "--install-upstream", "--apply", URL + "/loki/api/v1/push"):
                self.assertIn(want, args)
            self.assertTrue(os.path.exists(cfg))
            self.assertEqual(run("--install-upstream", "--alloy-add", os.path.join(d, "nope.sh"), "--loki-url", URL, "--config", cfg).returncode, 2)


if __name__ == "__main__":
    unittest.main()
