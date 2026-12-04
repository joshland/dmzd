"""The rig harness with impl=dmzd (Q-RIG-2): argv helper, staging, C6 wrapper, apply mapping, the build tool, the /dmzd.tgz route, the workflow."""
import http.client
import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import ci_run  # noqa: E402
import coord  # noqa: E402
import dmzd_build as B  # noqa: E402
import genwf  # noqa: E402
import suitelib as L  # noqa: E402


def script(path, body):
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n" + body)
    os.chmod(path, 0o755)


class Impl(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        for name, val in (("HOME_DIR", self.home), ("STATE", self.tmp)):
            p = mock.patch.object(L, name, val)
            p.start()
            self.addCleanup(p.stop)
        self.env = mock.patch.dict(os.environ, {"DMZ_IMPL": "dmzd"})
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("DMZD_BIN_DIR", None)

    def test_default_and_unknown(self):
        with mock.patch.dict(os.environ, {"DMZ_IMPL": ""}):
            self.assertEqual(L.impl(), "dmzd")
        with mock.patch.dict(os.environ, {"DMZ_IMPL": "ansible"}):
            self.assertRaises(ValueError, L.impl)

    def test_argv_helper(self):
        self.assertEqual(L.dmzctl_argv(), [f"{self.home}/bin/dmzctl"])
        self.assertEqual(L.client_argv(), [f"{self.home}/bin/dmz-client"])
        self.assertEqual(L.dmzctl_argv_unstaged("/x"), [f"{self.tmp}/dmzd/bin/dmzctl"])
        with mock.patch.dict(os.environ, {"DMZ_IMPL": "formula"}):
            self.assertEqual(L.dmzctl_argv(), [sys.executable, f"{self.home}/bin/dmzctl"])
            self.assertEqual(L.client_argv(), ["python3", f"{self.home}/bin/dmz-client"])
            self.assertEqual(L.dmzctl_argv_unstaged("/x"), [sys.executable, "/x/bin/dmzctl"])
            self.assertNotIn("DMZ_APPLY_VARS", L.rig_env())

    def test_rig_env(self):
        self.assertEqual(L.rig_env()["DMZ_APPLY_VARS"], "dmz_manage_resolv_conf=false")
        self.assertEqual(L.rig_env()["DMZ_HOME"], self.home)

    def test_stage_home(self):
        src = os.path.join(self.tmp, "dmzd", "bin")
        os.makedirs(src)
        for n in ("dmzctl", "dmz-client"):
            script(os.path.join(src, n), "exit 0\n")
        os.makedirs(self.home)
        open(os.path.join(self.home, "stale"), "w").close()
        self.assertEqual(L.stage_home(), self.home)
        self.assertEqual(sorted(os.listdir(self.home)), ["bin", "examples"])
        self.assertEqual(sorted(os.listdir(f"{self.home}/bin")), ["dmz-client", "dmzctl"])
        self.assertTrue(os.stat(f"{self.home}/bin/dmzctl").st_mode & stat.S_IXUSR)
        self.assertTrue(os.path.isdir(f"{self.home}/examples/rig"))

    def test_stage_home_without_binaries_says_so(self):
        with self.assertRaises(RuntimeError):
            L.stage_home()

    def test_bin_dir_override(self):
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        script(os.path.join(other, "dmzctl"), "exit 0\n")
        with mock.patch.dict(os.environ, {"DMZD_BIN_DIR": other}):
            L.stage_home()
        self.assertEqual(os.listdir(f"{self.home}/bin"), ["dmzctl"])

    def test_apply_mapping(self):
        f = L.DUT.dmzd_apply_argv
        d = f"{self.home}/bin/dmzctl"
        self.assertEqual(f(), [d, "apply"])
        self.assertEqual(f("firewall", ["-e", "dmz_install_tools=false"]), [d, "apply", "--tags", "firewall"])
        self.assertEqual(f(None, ["-e", "dmz_rename_links=true"]), [d, "apply", "-e", "dmz_rename_links=true"])
        self.assertEqual(f(None, ["--check", "--diff"]), [d, "apply", "--check"])
        self.assertEqual(f("dns,dhcp", ["-edmz_x=1", "-e", "a=b"]), [d, "apply", "--tags", "dns,dhcp", "-e", "dmz_x=1", "-e", "a=b"])

    def stub_dut(self):
        os.makedirs(f"{self.home}/bin")
        rec = os.path.join(self.tmp, "argv")
        script(f"{self.home}/bin/dmzctl", f'echo "$@" > {rec}\necho "PATH=$PATH" >> {rec}\necho "VARS=$DMZ_APPLY_VARS" >> {rec}\n'
                                          'echo "localhost : ok=3 changed=2 unreachable=0 failed=0"\nexit ${STUB_RC:-0}\n')
        return L.DUT.__new__(L.DUT), rec

    def test_ansible_runs_dmzctl_apply(self):
        d, rec = self.stub_dut()
        rc, out, secs = d.ansible(tags="firewall", extra=["--check", "--diff", "-e", "dmz_install_tools=false"])
        self.assertEqual((rc, "changed=2" in out), (0, True))
        self.assertGreaterEqual(secs, 0)
        lines = open(rec).read().splitlines()
        self.assertEqual(lines[0], "apply --tags firewall --check")
        self.assertEqual(lines[2], "VARS=dmz_manage_resolv_conf=false")
        with mock.patch.dict(os.environ, {"STUB_RC": "3"}):
            self.assertEqual(d.ansible()[0], 3)

    def test_c6_wrapper(self):
        fake = os.path.join(self.tmp, "realbin")
        os.makedirs(fake)
        script(os.path.join(fake, "nft"), 'echo "real nft $@"\n')
        wrap = L.stage_broken_copy_dmzd(os.path.join(self.tmp, "c6"), real_nft=os.path.join(fake, "nft"))
        w = os.path.join(wrap, "nft")
        bad = subprocess.run([w, "-c", "-f", "x"], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(L.C6_MARK, bad.stderr)
        ok = subprocess.run([w, "-f", "x"], capture_output=True, text=True)
        self.assertEqual((ok.returncode, ok.stdout.strip()), (0, "real nft -f x"))

    def test_c6_apply_puts_the_wrapper_first_on_path_and_mounts_it(self):
        d, rec = self.stub_dut()
        seen = {}

        def fake_run(argv, **kw):
            seen.update(argv=argv, env=kw["env"], cwd=kw["cwd"])
            return subprocess.CompletedProcess(argv, 1, "", "nft: failed")
        with mock.patch.object(L.subprocess, "run", fake_run):
            rc, out, _ = d.ansible(tags="firewall", home="/some/c6")
        self.assertEqual(rc, 1)
        self.assertTrue(seen["env"]["PATH"].startswith("/some/c6:"))
        self.assertEqual(seen["cwd"], self.home)
        self.assertEqual(seen["argv"][:5], ["unshare", "-m", "--propagation", "private", "sh"])
        self.assertIn("/some/c6/nft", seen["argv"])
        self.assertEqual(seen["argv"][-3:], ["apply", "--tags", "firewall"])


class Build(unittest.TestCase):
    GOMOD = "module x\n\ngo 1.27\n\ntoolchain go1.27.3\n\ntool (\n\tfoo\n)\n"

    def test_gomod(self):
        self.assertEqual(B.parse_gomod(self.GOMOD), ("1.27", "1.27.3"))
        self.assertEqual(B.parse_gomod("module x\ngo 1.25.1 // c\n"), ("1.25.1", None))
        self.assertEqual(B.wanted_go(self.GOMOD), "1.27.3")
        self.assertEqual(B.wanted_go("go 1.27\n"), "1.27")
        self.assertEqual(B.wanted_go(self.GOMOD, "1.28.1"), "1.28.1")
        self.assertRaises(B.BuildError, B.wanted_go, "module x\n")
        self.assertRaises(B.BuildError, B.wanted_go, "go 1.27\n", "1.2; id")

    def test_versions(self):
        self.assertTrue(B.go_is_enough("1.27.1", "1.27"))
        self.assertFalse(B.go_is_enough("1.26.9", "1.27"))
        self.assertFalse(B.go_is_enough(None, "1.27"))
        self.assertEqual(B.version_tuple("go1.27rc1"), (1, 27, 0))
        self.assertEqual(B.parse_version_go('package v\n\nvar Version = "1.3.0"\n'), "1.3.0")
        self.assertRaises(B.BuildError, B.parse_version_go, "package v\n")
        self.assertEqual(B.ldflags("1.3.0", "abc123"), "-X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=1.3.0+abc123")

    def test_pick_release(self):
        f = lambda v: {"version": v, "files": [{"os": "linux", "arch": "amd64", "kind": "archive", "filename": f"{v}.linux-amd64.tar.gz", "sha256": "h" + v}]}  # noqa: E731
        rels = [f("go1.28rc1"), f("go1.27.2"), f("go1.27.3"), f("go1.26.9")]
        self.assertEqual(B.pick_release(rels, "1.27"), ("go1.27.3.linux-amd64.tar.gz", "hgo1.27.3"))
        self.assertEqual(B.pick_release(rels, "1.27.2")[0], "go1.27.2.linux-amd64.tar.gz")
        self.assertRaises(B.BuildError, B.pick_release, rels, "1.28")

    def test_inputs(self):
        for ok in ("master", "v1.2.3", "feature/x_y-1", "0123abc"):
            self.assertEqual(B.check_ref(ok), ok)
        for bad in ("", "-x", "a b", "a;id", "$(id)", "a..b", "a`b`", "a\nb"):
            self.assertRaises(B.BuildError, B.check_ref, bad)
        self.assertRaises(B.BuildError, B.check_repo, "file:///etc")
        self.assertRaises(B.BuildError, B.check_repo, "https://x/y;id")
        B.check_repo(B.REPO)

    def make_bins(self, d, names):
        os.makedirs(d, exist_ok=True)
        for n in names:
            with open(os.path.join(d, n), "w") as fh:
                fh.write("bin " + n)
            os.chmod(os.path.join(d, n), 0o700)

    def test_tarball_roundtrip_and_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.make_bins(f"{tmp}/b", ["dmzd", "dmzctl", "dmz-vpn"])
            out = f"{tmp}/dmzd.tgz"
            packed = B.make_tarball(out, f"{tmp}/b", B.CMDS, "1.3.0+abc", "abc" * 13 + "a")
            self.assertEqual(packed, ["dmzd", "dmzctl", "dmz-vpn"])
            with tarfile.open(out) as tf:
                self.assertEqual(sorted(tf.getnames()), ["COMMIT", "VERSION", "bin/dmz-vpn", "bin/dmzctl", "bin/dmzd"])
                self.assertTrue(all(m.mode == 0o755 for m in tf.getmembers() if m.name.startswith("bin/")))
            with open(out, "rb") as fh:
                data = fh.read()
            os.makedirs(f"{tmp}/usr")
            names, ver, commit = B.unpack_and_install(data, f"{tmp}/o", f"{tmp}/usr")
            self.assertEqual((names, ver), (["dmz-vpn", "dmzctl", "dmzd"], "1.3.0+abc"))
            self.assertEqual(os.stat(f"{tmp}/usr/dmzctl").st_mode & 0o777, 0o755)
            self.assertEqual(open(f"{tmp}/o/bin/dmzd").read(), "bin dmzd")
            # the same through main(), from a file:// url
            self.assertEqual(B.main(["fetch", "--url", f"file://{out}", "--out", f"{tmp}/o2", "--bin-dir", f"{tmp}/usr"]), 0)
            self.assertTrue(os.path.exists(f"{tmp}/o2/COMMIT"))

    def test_irtt_is_pinned_and_built_into_the_tarball_without_stopping_the_build(self):
        import re
        self.assertRegex(B.IRTT_VERSION, r"^v[0-9]+\.[0-9]+\.[0-9]+$")          # a pinned release, never @latest
        src = open(os.path.join(RIG, "dmzd_build.py")).read()
        self.assertIn('f"{IRTT}@{IRTT_VERSION}"', src)
        self.assertRegex(src, r"WARNING: irtt was not built")                      # a failure is a warning: the probes SKIP, the dmzd binaries still ship
        self.assertTrue(re.search(r'names\.append\("irtt"\)', src))

    def test_hook_goes_to_usr_lib_dmz_beside_bin(self):
        # R-DNSN-13: Kea's run_script starts /usr/share/kea/scripts/kea-leaselink directly, so the rig installs the Zig hook there, not in /usr/bin
        with tempfile.TemporaryDirectory() as tmp:
            self.make_bins(f"{tmp}/b", ["dmzd", "kea-leaselink"])
            out = f"{tmp}/dmzd.tgz"
            B.make_tarball(out, f"{tmp}/b", list(B.CMDS) + [B.HOOK], "1.37.0+abc", "abc" * 13 + "a")
            with open(out, "rb") as fh:
                data = fh.read()
            os.makedirs(f"{tmp}/usr/bin")
            B.unpack_and_install(data, f"{tmp}/o", f"{tmp}/usr/bin")
            self.assertEqual(os.stat(f"{tmp}/usr/share/kea/scripts/kea-leaselink").st_mode & 0o777, 0o755)
            self.assertFalse(os.path.exists(f"{tmp}/usr/bin/kea-leaselink"))
            self.assertTrue(os.path.exists(f"{tmp}/usr/bin/dmzd"))

    def test_hook_build_failure_fails_the_build_without_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(f"{tmp}/src/hook/kea-leaselink")
            os.makedirs(f"{tmp}/bin")
            real_zig, real_run = B.ensure_zig, B.run
            B.ensure_zig = lambda: "/usr/bin/zig"

            def failing(cmd, **kw):
                raise B.BuildError("zig build failed (rc 1): boom")
            B.run = failing
            try:
                with self.assertRaises(B.BuildError) as cm:
                    B.build_hook(f"{tmp}/src", f"{tmp}/bin", {}, tmp)
            finally:
                B.ensure_zig, B.run = real_zig, real_run
            self.assertIn("no fallback", str(cm.exception))
            self.assertFalse(os.path.exists(f"{tmp}/bin/kea-leaselink"))

    def test_clone_token_in_header_not_argv_and_redacted(self):
        env = B.git_env("s3cret")
        self.assertEqual((env["GIT_CONFIG_KEY_0"], env["GIT_CONFIG_VALUE_0"]), ("http.extraHeader", "Authorization: token s3cret"))
        self.assertNotIn("GIT_CONFIG_COUNT", B.git_env(None))
        self.assertEqual(B.redact("fatal: s3cret leaked", "s3cret"), "fatal: *** leaked")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(B, "run", side_effect=B.BuildError("stop")) as r:
                self.assertRaises(B.BuildError, B.clone, "https://x/y.git", "master", f"{tmp}/src", "s3cret")
            cmd = r.call_args[0][0]
            self.assertNotIn("s3cret", " ".join(cmd))
            self.assertEqual(r.call_args[1]["secret"], "s3cret")

    def test_no_binaries_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertRaises(B.BuildError, B.make_tarball, f"{tmp}/x.tgz", tmp, B.CMDS, "v", "c")

    def test_extraction_refuses_traversal(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("../evil")
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertRaises(B.BuildError, B.unpack_and_install, buf.getvalue(), f"{tmp}/o", tmp)
            self.assertFalse(os.path.exists(f"{tmp}/evil"))

    def test_main_reports_failure_with_rc_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(B.main(["build", "--ref", "a;b", "--out", f"{tmp}/x.tgz"]), 1)
            self.assertEqual(B.main(["fetch", "--url", "ftp://x", "--out", f"{tmp}/o"]), 1)


class Route(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.object(coord, "DMZD_TGZ", os.path.join(self.tmp, "dmzd.tgz"))
        p.start()
        self.addCleanup(p.stop)
        self.srv = coord.Server(("127.0.0.1", 0), coord.Http)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def get(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read()

    def test_404_until_it_exists_then_the_bytes(self):
        self.assertEqual(self.get("/dmzd.tgz")[0], 404)
        with open(coord.DMZD_TGZ, "wb") as fh:
            fh.write(b"\x1f\x8bdata")
        self.assertEqual(self.get("/dmzd.tgz"), (200, b"\x1f\x8bdata"))
        self.assertEqual(self.get("/dmzd.tgz?x=1")[0], 200)

    def test_other_paths_keep_the_json_answer_and_no_traversal(self):
        with open(coord.DMZD_TGZ, "wb") as fh:
            fh.write(b"secret")
        for p in ("/", "/x", "/dmzd.tgz/../../etc/passwd", "/../dmzd.tgz", "//dmzd.tgz", "/DMZD.TGZ"):
            st, body = self.get(p)
            self.assertEqual(st, 200, p)
            self.assertIn(b'"service"', body, p)
            self.assertNotIn(b"secret", body, p)


class Workflow(unittest.TestCase):
    def setUp(self):
        import yaml
        self.text = genwf.build()
        self.wf = yaml.safe_load(self.text)

    def test_deterministic_and_committed(self):
        self.assertEqual(self.text, genwf.build())
        with open(genwf.OUT) as fh:
            self.assertEqual(fh.read(), self.text, "run python3 tests/rig/genwf.py")

    def test_inputs(self):
        ins = self.wf.get("on", self.wf.get(True))["workflow_dispatch"]["inputs"]
        self.assertEqual((ins["impl"]["default"], ins["impl"]["options"]), ("dmzd", ["dmzd"]))
        self.assertEqual(ins["dmzd_ref"]["default"], "")  # empty: the dispatched commit

    def test_every_job_fetches_only_for_dmzd_and_exports_the_impl(self):
        for name, job in self.wf["jobs"].items():
            steps = job["steps"]
            dm = [s for s in steps if "dmzd" in s["name"].lower() and "if" in s]
            self.assertEqual(len(dm), 1, name)
            self.assertEqual(dm[0]["if"], "${{ inputs.impl == 'dmzd' }}", name)
            self.assertEqual(steps[0]["name"], "Fetch the commit", name)
            self.assertIs(steps[2 if steps[1]["name"].startswith("Roll back") else 1], dm[0], name)   # story jobs roll back a leftover first (runs 899, 900)
            self.assertEqual(steps[-1 if name not in ("e-reboot", "z-hostb", "z2-arm") else -2]["env"], {"DMZ_IMPL": "${{ inputs.impl }}", "DMZ_RIG_HE": "${{ vars.DMZ_RIG_HE || secrets.DMZ_RIG_HE }}",
                                                                                                    "DMZ_RIG_HE_SA": "${{ vars.DMZ_RIG_HE_SA || secrets.DMZ_RIG_HE_SA }}",
                                                                                                    "DMZ_RIG_HE_UPDATE_KEY": "${{ secrets.DMZ_RIG_HE_UPDATE_KEY }}",
                                                                                                    "DMZ_RIG_HE_SA_UPDATE_KEY": "${{ secrets.DMZ_RIG_HE_SA_UPDATE_KEY }}"}, name)
            for s in steps:
                self.assertNotIn("inputs.", s.get("run", ""), name)

    def test_build_in_coord_fetch_elsewhere(self):
        run = self.wf["jobs"]["coord"]["steps"][1]["run"]
        self.assertIn("dmzd_build.py build", run)
        self.assertIn("/var/lib/dmz-rig/dmzd.tgz", run)
        self.assertEqual(self.wf["jobs"]["coord"]["steps"][1]["env"], {
            "DMZD_REF": "${{ inputs.dmzd_ref }}", "DMZD_REPO": "${{ vars.DMZD_REPO }}",
            "DMZD_GO_VERSION": "${{ vars.DMZD_GO_VERSION }}", "DMZD_CLONE_TOKEN": "${{ secrets.DMZD_CLONE_TOKEN }}"})
        for name, job in self.wf["jobs"].items():
            if name != "coord":
                self.assertIn(f"dmzd_build.py fetch --url http://{genwf.COORD_ADDR}:8081/dmzd.tgz", next(st for st in job["steps"] if st.get("name", "").startswith("Fetch dmzd"))["run"], name)

    def test_ref_whitelist_in_the_build_step(self):
        run = self.wf["jobs"]["coord"]["steps"][1]["run"]
        body = run.replace("python3 tests/rig/dmzd_build.py", "echo build")
        body = body.replace("mkdir -p /var/lib/dmz-rig", "true")
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/src")
            for ref, ok in (("master", True), ("feature/a_b-1.2", True), ("", True), ("a b", False), ("$(id)", False), ("a;b", False)):
                r = subprocess.run(["sh", "-c", body], cwd=d, capture_output=True, text=True, env=dict(os.environ, DMZD_REF=ref, GITHUB_SHA="0" * 40))
                self.assertEqual(r.returncode == 0, ok, (ref, r.stderr))

    def test_other_workflows_untouched_by_genwf(self):
        self.assertNotIn("impl", open(os.path.join(ROOT, ".forgejo", "workflows", "rig-stage1.yml")).read())


class CiRunInputs(unittest.TestCase):
    def test_impl_and_ref_pass_the_check(self):
        ci_run.check_dispatch_args("rig-suite.yml", "phases: A; he: off", {"suite": "phases: A; he: off", "impl": "dmzd", "dmzd_ref": "feature/x-1.2"}, "master")
        for bad in ({"dmzd_ref": "a b"}, {"dmzd_ref": "a;b"}, {"impl": "$(id)"}):
            self.assertRaises(ValueError, ci_run.check_dispatch_args, "rig-suite.yml", None, bad, "master")


if __name__ == "__main__":
    unittest.main()


class ZigVersion(unittest.TestCase):
    """The Kea hook needs Zig 0.17.x and nothing else (owner, 2026-11-14)."""

    def test_only_017_is_accepted(self):
        for ver, ok in (("0.17.0", True), ("0.17.1", True), ("0.16.0", False), ("0.18.0", False), ("1.17.0", False), ("", False), ("0.170.0", False)):
            self.assertEqual(B.zig_version_ok(ver), ok, ver)
