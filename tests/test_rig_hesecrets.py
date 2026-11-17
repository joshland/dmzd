# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/hesecrets.py: the Hurricane Electric values and the update password live under /var/lib/dmz-rig/secrets, outside /etc/dmz, because the rig's rollback
script removes /etc/dmz (rig run 530-era finding, 2026-11-17: the password files placed at /etc/dmz/he/update.secret were gone after the first clean-up)."""
import json
import os
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import hesecrets as H  # noqa: E402
import suitelib as L  # noqa: E402


class HESecrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "secrets")
        os.makedirs(self.dir, mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, text, mode=0o600):
        p = os.path.join(self.dir, name)
        with open(p, "w") as fh:
            fh.write(text)
        os.chmod(p, mode)
        return p

    def test_the_store_is_not_under_etc_dmz_and_not_wiped_by_the_rollback(self):
        self.assertFalse(H.SECRETS_DIR.startswith("/etc/dmz"))
        self.assertTrue(H.SECRETS_DIR.startswith(L.STATE), "next to the rig's own state, which the rollback keeps")
        # the rollback script removes /etc/dmz as a whole: that is why the password cannot stay there
        self.assertIn("rm -rf /etc/dmz\n", L.ROLLBACK_SH)
        self.assertNotIn(H.SECRETS_DIR, L.ROLLBACK_SH)

    def test_the_environment_wins_over_the_file(self):
        self.put("he.json", json.dumps({"server_ipv4": "192.0.2.9"}))
        got = H.load_values("DMZ_RIG_HE", "he.json", environ={"DMZ_RIG_HE": '{"server_ipv4": "203.0.113.7x"}'}, root=self.dir)
        self.assertEqual(got, {"server_ipv4": "203.0.113.7x"})

    def test_the_file_is_used_when_the_environment_is_empty(self):
        self.put("he.json", json.dumps({"tunnel_id": 42}))
        self.assertEqual(H.load_values("DMZ_RIG_HE", "he.json", environ={"DMZ_RIG_HE": ""}, root=self.dir), {"tunnel_id": 42})
        self.assertEqual(H.load_values("DMZ_RIG_HE", "he.json", environ={}, root=self.dir), {"tunnel_id": 42})

    def test_nothing_at_all_is_an_empty_dict(self):
        self.assertEqual(H.load_values("DMZ_RIG_HE", "he.json", environ={}, root=self.dir), {})

    def test_a_value_that_is_not_json_says_which_source_and_never_shows_the_text(self):
        # run 544: DMZ_RIG_HE_SA arrived but was not a JSON object; the old message named the file and the parser's position only
        with self.assertRaises(H.SecretError) as cm:
            H.load_values("DMZ_RIG_HE_SA", "he-sa.json", environ={"DMZ_RIG_HE_SA": "1000001 hunter2-not-json"}, root=self.dir)
        self.assertIn("DMZ_RIG_HE_SA", str(cm.exception))
        self.assertIn("JSON object", str(cm.exception))
        self.assertNotIn("hunter2", str(cm.exception))
        with self.assertRaises(H.SecretError) as cm:
            H.load_values("DMZ_RIG_HE_SA", "he-sa.json", environ={"DMZ_RIG_HE_SA": "[1, 2]"}, root=self.dir)
        self.assertIn("JSON object", str(cm.exception))
        self.put("he-sa.json", "oops")
        with self.assertRaises(H.SecretError) as cm:
            H.load_values("DMZ_RIG_HE_SA", "he-sa.json", environ={}, root=self.dir)
        self.assertIn("he-sa.json", str(cm.exception))

    def test_check_reports_the_state_of_the_four_secrets_and_never_a_value(self):
        good1 = {"server_ipv4": "216.66.80.26", "client_ipv4_public": "93.184.216.34", "server_ipv6": "2001:470:a:659::1", "client_ipv6": "2001:470:a:659::2/64",
                 "routed_64": "2001:470:b:659::/64"}
        good2 = dict(good1, tunnel_id=12345, username="someone", update_url="https://ipv4.tunnelbroker.net/nic/update")
        env = {"DMZ_RIG_HE": json.dumps(good1), "DMZ_RIG_HE_SA": json.dumps(good2), "DMZ_RIG_HE_UPDATE_KEY": "kEy-one-secret", "DMZ_RIG_HE_SA_UPDATE_KEY": "kEy-two-secret"}
        lines, bad = H.check(env, root=self.dir)
        self.assertEqual(bad, 0, lines)
        text = "\n".join(lines)
        for secret in ("kEy-one-secret", "kEy-two-secret", "216.66.80.26", "someone", "12345"):
            self.assertNotIn(secret, text)          # no value ever appears
        self.assertIn("DMZ_RIG_HE_SA", text)

    def test_the_check_workflow_passes_all_four_secrets_and_runs_nothing_else(self):
        text = open(os.path.join(ROOT, ".forgejo", "workflows", "he-secrets-check.yml")).read()
        for name in ("DMZ_RIG_HE", "DMZ_RIG_HE_SA"):
            self.assertIn(f"{name}: ${{{{ vars.{name} || secrets.{name} }}}}", text)
        for name in ("DMZ_RIG_HE_UPDATE_KEY", "DMZ_RIG_HE_SA_UPDATE_KEY"):
            self.assertIn(f"{name}: ${{{{ secrets.{name} }}}}", text)
        self.assertIn("python3 tests/rig/hesecrets.py check", text)
        self.assertNotIn("suite.py", text)

    def test_tunnel_2_needs_no_update_url_because_the_mesh_has_a_default(self):
        # run 563: a complete tunnel 2 object without update_url was reported missing; mesh.HE_SA already carries https://ipv4.tunnelbroker.net/nic/update
        obj = {"tunnel_id": 1, "username": "u", "server_ipv4": "216.66.80.26", "client_ipv6": "2001:470:1f18:1::2/64", "server_ipv6": "2001:470:1f18:1::1",
               "routed_64": "2001:470:1f19:1::/64", "client_ipv4_public": "93.184.216.34"}
        env = {"DMZ_RIG_HE": json.dumps({k: obj[k] for k in H.NEED_HE}), "DMZ_RIG_HE_SA": json.dumps(obj), "DMZ_RIG_HE_UPDATE_KEY": "a" * 16, "DMZ_RIG_HE_SA_UPDATE_KEY": "b" * 16}
        lines, bad = H.check(env, root=self.dir)
        self.assertEqual(bad, 0, lines)
        self.assertNotIn("update_url", H.NEED_HE_SA)

    def test_check_names_each_problem(self):
        env = {"DMZ_RIG_HE": "1000001 not-json", "DMZ_RIG_HE_SA": json.dumps({"tunnel_id": 1, "server_ipv4": "198.51.100.82"}),
               "DMZ_RIG_HE_UPDATE_KEY": "", "DMZ_RIG_HE_SA_UPDATE_KEY": "two words"}
        lines, bad = H.check(env, root=self.dir)
        text = "\n".join(lines)
        self.assertGreaterEqual(bad, 4)
        self.assertIn("DMZ_RIG_HE is not valid JSON", text)
        self.assertIn("DMZ_RIG_HE_SA", text)
        self.assertIn("missing keys", text)                       # routed_64, username ...
        self.assertIn("documentation placeholder", text)
        self.assertIn("DMZ_RIG_HE_UPDATE_KEY is not set", text)
        self.assertIn("DMZ_RIG_HE_SA_UPDATE_KEY", text)
        self.assertNotIn("not-json", text)
        self.assertNotIn("two words", text)

    def test_the_parse_error_says_how_the_text_starts_without_showing_it(self):
        with self.assertRaises(H.SecretError) as cm:
            H.load_values("DMZ_RIG_HE_SA", "he-sa.json", environ={"DMZ_RIG_HE_SA": "5 hunter2"}, root=self.dir)
        msg = str(cm.exception)
        self.assertIn("9 characters", msg)
        self.assertIn("does not start with '{'", msg)
        self.assertNotIn("hunter2", msg)

    def test_a_values_file_others_can_read_is_refused(self):
        self.put("he.json", "{}", mode=0o644)
        with self.assertRaises(H.SecretError):
            H.load_values("DMZ_RIG_HE", "he.json", environ={}, root=self.dir)

    def test_placeholders_are_recognised(self):
        self.assertTrue(H.is_placeholder({"server_ipv4": "198.51.100.238", "client_ipv6": "2001:db8:a::2/64"}))
        self.assertTrue(H.is_placeholder({"server_ipv6": "2001:db8:1f18:32d::1"}))
        self.assertFalse(H.is_placeholder({"server_ipv4": "216.66.80.26", "server_ipv6": "2001:470:1f18:32d::1", "client_ipv6": "2001:470:1f18:32d::2/64"}))

    def test_the_update_password_is_installed_with_mode_0600_and_the_dir_0700(self):
        self.put("he-update.secret", "s3cret\n")
        dest = os.path.join(self.tmp.name, "etc-dmz", "he", "update.secret")
        ok, why = H.install_update_secret(tunnel="he", dest=dest, root=self.dir)
        self.assertTrue(ok, why)
        self.assertEqual(open(dest).read(), "s3cret\n")
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(dest)).st_mode), 0o700)
        self.assertNotIn("s3cret", why)               # the password is never in a message

    def test_each_tunnel_has_its_own_secret_and_its_own_file(self):
        self.assertEqual(H.TUNNELS["he"], ("DMZ_RIG_HE_UPDATE_KEY", "he-update.secret"))
        self.assertEqual(H.TUNNELS["he_sa"], ("DMZ_RIG_HE_SA_UPDATE_KEY", "he-sa-update.secret"))
        self.put("he-update.secret", "key-one\n")
        self.put("he-sa-update.secret", "key-two\n")
        d1, d2 = os.path.join(self.tmp.name, "a", "u"), os.path.join(self.tmp.name, "b", "u")
        self.assertTrue(H.install_update_secret(tunnel="he", dest=d1, root=self.dir, environ={})[0])
        self.assertTrue(H.install_update_secret(tunnel="he_sa", dest=d2, root=self.dir, environ={})[0])
        self.assertEqual((open(d1).read(), open(d2).read()), ("key-one\n", "key-two\n"))

    def test_a_secret_of_one_tunnel_is_never_used_for_the_other(self):
        dest = os.path.join(self.tmp.name, "e", "u")
        ok, why = H.install_update_secret(tunnel="he_sa", dest=dest, root=self.dir, environ={"DMZ_RIG_HE_UPDATE_KEY": "tunnel-one-key"})
        self.assertFalse(ok)
        self.assertIn("DMZ_RIG_HE_SA_UPDATE_KEY", why)
        self.assertFalse(os.path.exists(dest))
        with self.assertRaises(KeyError):
            H.install_update_secret(tunnel="nope", dest=dest, root=self.dir, environ={})

    def test_the_password_can_come_from_a_forgejo_secret_instead_of_a_file(self):
        dest = os.path.join(self.tmp.name, "e", "he", "update.secret")
        ok, why = H.install_update_secret(tunnel="he_sa", dest=dest, root=self.dir, environ={"DMZ_RIG_HE_SA_UPDATE_KEY": "from-secret\nignored\n"})
        self.assertTrue(ok, why)
        self.assertEqual(open(dest).read(), "from-secret\n")
        self.assertNotIn("from-secret", why)
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o600)

    def test_the_secret_wins_over_the_file_and_an_empty_secret_falls_back_to_the_file(self):
        self.put("he-sa-update.secret", "from-file\n")
        dest = os.path.join(self.tmp.name, "e", "update.secret")
        H.install_update_secret(tunnel="he_sa", dest=dest, root=self.dir, environ={"DMZ_RIG_HE_SA_UPDATE_KEY": "from-secret"})
        self.assertEqual(open(dest).read(), "from-secret\n")
        H.install_update_secret(tunnel="he_sa", dest=dest, root=self.dir, environ={"DMZ_RIG_HE_SA_UPDATE_KEY": "  "})
        self.assertEqual(open(dest).read(), "from-file\n")

    def test_the_workflows_pass_the_secrets_and_the_variables(self):
        for wf in ("rig-suite.yml", "rig-sa-suite.yml", "rig-mesh-suite.yml", "rig-xrig-suite.yml", "rig-failover-suite.yml", "rig-perf-suite.yml"):
            text = open(os.path.join(ROOT, ".forgejo", "workflows", wf)).read()
            for name in ("DMZ_RIG_HE", "DMZ_RIG_HE_SA"):
                self.assertIn(f"{name}: ${{{{ vars.{name} || secrets.{name} }}}}", text, wf)
            for name in ("DMZ_RIG_HE_UPDATE_KEY", "DMZ_RIG_HE_SA_UPDATE_KEY"):
                self.assertIn(f"{name}: ${{{{ secrets.{name} }}}}", text, wf)

    def test_a_missing_or_loose_or_empty_password_is_a_failure_that_names_the_fix(self):
        dest = os.path.join(self.tmp.name, "d", "update.secret")
        ok, why = H.install_update_secret(tunnel="he", dest=dest, root=self.dir)
        self.assertFalse(ok)
        self.assertIn(os.path.join(self.dir, "he-update.secret"), why)
        self.put("he-update.secret", "x\n", mode=0o644)
        ok, why = H.install_update_secret(tunnel="he", dest=dest, root=self.dir)
        self.assertFalse(ok)
        self.assertIn("0600", why)
        self.put("he-update.secret", "\n", mode=0o600)
        ok, why = H.install_update_secret(tunnel="he", dest=dest, root=self.dir)
        self.assertFalse(ok)
        self.assertIn("empty", why)
        self.assertFalse(os.path.exists(dest))

    def test_he_on_with_placeholders_is_a_failure_and_he_off_is_information(self):
        ph = {"server_ipv4": "198.51.100.1"}
        self.assertEqual(H.judge(ph, he_on=True)[0], "FAIL")
        self.assertEqual(H.judge(ph, he_on=False)[0], "INFO")
        self.assertEqual(H.judge({"server_ipv4": "216.66.80.26"}, he_on=True)[0], "PASS")


if __name__ == "__main__":
    unittest.main()
