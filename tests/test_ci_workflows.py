"""The CI workflows (ci, release, publish) and the release scripts: structure, the tag check, and packaging/ci/release.sh against a fake Forgejo."""
import glob
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
WF = os.path.join(ROOT, ".forgejo", "workflows")
CI = os.path.join(ROOT, "packaging", "ci")
FAKE = os.path.join(ROOT, "tests", "ci_fake_curl.py")
NEW = ("ci", "ci-netns", "release", "publish", "release-webbs")
RIG_LABELS = {"hosta", "hostb", "hostc", "cli1", "cli2", "cliw", "sa-a", "sa-b", "sa-cli", "sa-isp", "clic"}
ARCH_IMAGE = "archlinux:base-20261101.0.620205"   # a dated image, not `latest` (S-14); move it forward on purpose, in one commit
TOKEN = "s3cr3t-token-value-0123456789"


def load(name):
    with open(os.path.join(WF, name + ".yml")) as fh:
        d = yaml.safe_load(fh)
    d["on"] = d.pop(True, d.get("on"))      # YAML 1.1 reads the key `on` as True
    return d


def labels(d):
    out = set()
    for j in d["jobs"].values():
        r = j["runs-on"]
        out.update(r if isinstance(r, list) else [r])
    return out


def raw(name):
    with open(os.path.join(WF, name + ".yml")) as fh:
        return fh.read()


class Workflows(unittest.TestCase):
    def test_parse_and_names(self):
        for n in NEW:
            d = load(n)
            self.assertEqual(d["name"], n)
            self.assertTrue(d["jobs"], n)

    def test_runner_labels_are_the_docker_ones_and_never_a_rig_label(self):
        known = set()
        for f in glob.glob(os.path.join(WF, "*.yml")):
            if os.path.basename(f)[:-4] in NEW:
                continue
            known |= labels(yaml.safe_load(open(f)))
        for n in NEW:
            got = labels(load(n))
            self.assertFalse(got & RIG_LABELS, f"{n} uses a rig runner: {got & RIG_LABELS}")
            self.assertLessEqual(got, known, f"{n}: a label no other workflow uses")
            self.assertLessEqual(got, {"docker", "git-ci-0"}, n)

    def test_no_workflow_touches_the_rig(self):
        for n in NEW:
            t = raw(n)
            for word in ("rig-suite", "rig-sa", "rig-xrig", "ci_run.py", "DMZ_CI_REPO"):
                self.assertNotIn(word, t, f"{n} mentions {word}")

    def test_ci_triggers_and_concurrency(self):
        d = load("ci")
        self.assertEqual(d["on"]["push"]["branches"], ["master"])
        self.assertIn("pull_request", d["on"])
        self.assertIn("workflow_dispatch", d["on"])
        self.assertTrue(d["concurrency"]["cancel-in-progress"])
        self.assertIn("github.ref", d["concurrency"]["group"])

    def test_ci_jobs_and_report_only_vuln(self):
        d = load("ci")
        self.assertLessEqual({"check", "provider", "freshness", "python", "vuln", "summary"}, set(d["jobs"]))
        # Forgejo ignores job-level continue-on-error and marks the run failed (runs 268 to 727): no job of ci.yml may rely on it; vuln is report-only in its step
        for name, job in d["jobs"].items():
            self.assertNotIn("continue-on-error", job, name)
        vuln_step = d["jobs"]["vuln"]["steps"][-1]["run"]
        self.assertIn("regress.sh vuln ||", vuln_step)
        self.assertEqual(set(d["jobs"]["summary"]["needs"]), {"check", "provider", "freshness", "python", "validators", "webbs"})

    def test_netns_tier_is_its_own_dispatch_only_workflow(self):
        # A-4c: the netns job is privileged and runs through regress.sh netns; the docker runner cannot run it, so it lives in ci-netns.yml (dispatch only), not in ci.yml
        self.assertNotIn("netns", load("ci")["jobs"])
        d = load("ci-netns")
        self.assertEqual(list(d["on"]), ["workflow_dispatch"])
        job = d["jobs"]["netns"]
        self.assertEqual(job["container"]["options"], "--privileged")
        self.assertIn("packaging/ci/regress.sh netns", raw("ci-netns"))

    def test_ci_runs_the_steps_through_regress_sh(self):
        t = raw("ci")
        for step in ("check", "provider", "freshness", "python", "vuln"):
            self.assertIn(f"packaging/ci/regress.sh {step}", t)

    def test_release_triggers(self):
        d = load("release")
        self.assertEqual(d["on"]["push"]["tags"], ["v*"])
        self.assertTrue(d["on"]["workflow_dispatch"]["inputs"]["tag"]["required"])

    def test_release_chain(self):
        j = load("release")["jobs"]
        self.assertEqual(set(j), {"verify", "gate", "arch", "other-distros", "binaries", "draft", "draft-more"})
        for n in ("gate", "arch", "other-distros", "binaries"):
            self.assertEqual(j[n]["needs"], "verify", n)
        # the draft is independent of the other distributions: it must not wait for a job that may never get a runner
        self.assertEqual(set(j["draft"]["needs"]), {"verify", "gate", "arch", "binaries"})
        self.assertNotIn("other-distros", j["draft"]["needs"])
        self.assertTrue(j["other-distros"]["continue-on-error"])
        self.assertNotIn("continue-on-error", j["arch"])
        self.assertEqual(set(j["draft-more"]["needs"]), {"draft", "other-distros"})
        self.assertIn("needs.other-distros.result == 'success'", j["draft-more"]["if"])
        self.assertEqual(j["draft-more"]["env"]["REPLACE_ASSETS"], "1")
        self.assertNotIn("REPLACE_ASSETS", j["draft"]["env"])

    def test_container_jobs_run_in_arch_and_need_no_nested_docker(self):
        # run 45: the job container of the `docker` label has no docker CLI. Every job that builds runs in `container: archlinux:latest`.
        for n in NEW:
            for name, job in load(n)["jobs"].items():
                text = yaml.safe_dump(job)
                if job["runs-on"] == "git-ci-0":
                    continue                           # the other distributions' packages: a real docker daemon is the point (see the probe)
                self.assertNotIn("docker run", text, f"{n}/{name}")
                self.assertNotIn("docker build", text, f"{n}/{name}")
                self.assertNotIn("packaging/build.sh", text, f"{n}/{name}")
        for n, jobs in (("ci", ("check", "provider", "freshness", "python", "vuln", "fuzz")), ("ci-netns", ("netns",)), ("release", ("gate", "arch", "binaries", "draft", "draft-more")),
                        ("publish", ("registries",))):
            d = load(n)["jobs"]
            for name in jobs:
                job = d[name]
                self.assertEqual(job["runs-on"], "docker", f"{n}/{name}")
                self.assertEqual(job["container"]["image"], ARCH_IMAGE, f"{n}/{name}")
                first = job["steps"][0]["run"]
                self.assertIn("pacman -Syu --noconfirm --needed", first, f"{n}/{name}")
                self.assertIn("nodejs", first, f"{n}/{name}: the JavaScript actions need node in the container")
                uses = [i for i, st in enumerate(job["steps"]) if "uses" in st]
                self.assertTrue(uses and uses[0] > 0, f"{n}/{name}: the prepare step must come before the first action")
        for n, name in (("ci", "check"), ("ci", "provider"), ("ci", "freshness"), ("ci", "python"), ("ci", "vuln"), ("release", "gate")):
            self.assertEqual(load(n)["jobs"][name]["env"]["DMZD_CI_NATIVE"], "1", f"{n}/{name}")

    def test_the_other_distributions_need_a_docker_daemon_and_no_javascript_to_fetch(self):
        job = load("release")["jobs"]["other-distros"]
        self.assertEqual(job["runs-on"], "git-ci-0")
        self.assertTrue(job["continue-on-error"])
        self.assertNotIn("container", job)
        fetch = job["steps"][0]["run"]
        self.assertIn("git fetch", fetch)
        self.assertNotIn("uses", job["steps"][0])       # a host runner may have no node
        self.assertIn("packaging/build.sh", job["steps"][1]["run"])
        self.assertIn("runner-probe", raw("release"))     # the comment says it waits for the probe's answer

    def test_the_arch_packages_are_built_by_a_build_user_not_root(self):
        t = yaml.safe_dump(load("release")["jobs"]["arch"])
        self.assertIn("packaging/ci/build-arch.sh", t)
        b = open(os.path.join(CI, "build-arch.sh")).read()
        self.assertIn("useradd", b)
        self.assertIn("makepkg -f --nocheck --noconfirm -d", b)
        self.assertIn('su "$user"', b)
        self.assertNotIn("sudo", b)

    def test_regress_runs_natively_or_re_runs_itself_in_docker(self):
        t = open(os.path.join(CI, "regress.sh")).read()
        self.assertIn("DMZD_CI_NATIVE", t)
        self.assertIn("exec docker run --rm -e DMZD_CI_NATIVE=1", t)       # the local path
        self.assertIn('safe.directory "$(pwd)"', t)
        self.assertNotIn("safe.directory /src", t)

    def test_release_verifies_the_tag_and_makes_a_draft_only(self):
        t = raw("release")
        self.assertIn("packaging/ci/check-tag.sh", t)
        self.assertIn("release.sh draft", t)
        self.assertNotIn("release.sh publish", t)
        self.assertNotIn('"draft": false', t.lower())

    def test_release_webbs_is_a_small_separate_release(self):
        """R-WEB-27: a webbs-v* tag builds dmzd-webbs alone (a smoke test of its packages, one Arch package) and drafts it; the full release is not started by it."""
        d = load("release-webbs")
        self.assertEqual(d["on"]["push"]["tags"], ["webbs-v*"])
        self.assertTrue(d["on"]["workflow_dispatch"]["inputs"]["tag"]["required"])
        self.assertEqual(sorted(d["jobs"]), ["arch", "draft", "smoke", "verify"])
        t = raw("release-webbs")
        self.assertIn("TAG_PREFIX: webbs-", t)
        self.assertIn("go test", t)
        self.assertIn("./internal/webbs", t)
        self.assertIn("ONLY_PKG=dmzd-webbs", t)
        self.assertIn("release.sh draft", t)
        self.assertNotIn("release.sh publish", t)
        self.assertNotIn("regress.sh all", t)
        self.assertNotIn("rig", t.replace("trigger", ""))
        for tag in d["on"]["push"]["tags"]:
            self.assertFalse(tag.startswith("v"), "release.yml's v* filter must not see it")
        self.assertEqual(load("release")["on"]["push"]["tags"], ["v*"])
        self.assertLessEqual(labels(d), {"docker"})

    def test_publish_handles_a_webbs_release_signed_and_arch_only(self):
        t = raw("publish")
        self.assertNotIn("startsWith(", t)       # no skip: a webbs tag is published like a release
        self.assertIn("webbs-v*) export TAG_PREFIX=webbs- ARCH_ONLY=1", t)
        self.assertLess(t.index("ARCH_ONLY=1"), t.index("release.sh fetch"))
        self.assertLess(t.index("verify-signed.sh published"), t.index("release.sh registry"))   # R-WEB-27: the signature check still comes first

    def test_build_arch_can_build_one_package(self):
        t = open(os.path.join(CI, "build-arch.sh")).read()
        self.assertIn("ONLY_PKG", t)
        pk = open(os.path.join(ROOT, "packaging", "arch", "PKGBUILD")).read()
        self.assertIn("DMZD_ONLY_PKG", pk)       # the build then skips the Kea hook and the Terraform provider
        self.assertIn('pkgname=("$DMZD_ONLY_PKG")', pk)

    def test_publish_triggers(self):
        d = load("publish")
        self.assertEqual(d["on"]["release"]["types"], ["published"])
        self.assertTrue(d["on"]["workflow_dispatch"]["inputs"]["tag"]["required"])
        t = raw("publish")
        for sub in ("release.sh fetch", "release.sh registry", "release.sh summary"):
            self.assertIn(sub, t)
        self.assertLess(t.index("release.sh fetch"), t.index("release.sh registry"))

    def test_every_dispatch_input_has_a_type(self):
        # report-159: Forgejo 17 draws a Run workflow input from its `type`; without one the form shows "Invalid input type" and no field, so
        # publish could not be run by hand from the web page
        for f in sorted(glob.glob(os.path.join(WF, "*.yml"))):
            d = load(os.path.basename(f)[:-4])
            wd = (d["on"] or {}).get("workflow_dispatch") if isinstance(d["on"], dict) else None
            for k, v in ((wd or {}).get("inputs") or {}).items():
                self.assertIn((v or {}).get("type"), ("string", "choice", "boolean", "number"), f"{os.path.basename(f)} input {k}")

    def test_the_secret_is_the_one_name_and_never_echoed(self):
        for n in NEW:
            t = raw(n)
            for line in t.splitlines():
                if "secrets." in line:
                    # the token, and (code signing, docs/ci/signing/README.md) the fingerprint of the release key: the only two secrets, each only as an env entry
                    self.assertTrue(any(f"secrets.{k}" in line for k in ("DMZD_RELEASE_TOKEN", "DMZD_RELEASE_FPR")), f"{n}: {line}")
                    self.assertTrue(line.strip().startswith(("DMZD_RELEASE_TOKEN:", "DMZD_RELEASE_FPR:")), f"{n}: the secret is used outside an env entry: {line}")
                self.assertNotRegex(line, r"(echo|printf).*(TOKEN|secrets)", f"{n}: {line}")
            self.assertNotIn("-e DMZD_RELEASE_TOKEN=", t, n)         # by name only, never a value on the command line
        self.assertIn("secrets.DMZD_RELEASE_TOKEN", raw("release"))
        self.assertIn("secrets.DMZD_RELEASE_TOKEN", raw("publish"))
        self.assertNotIn("secrets.", raw("ci"))

    def test_user_input_reaches_scripts_through_env_not_inline(self):
        for n in ("release", "publish"):
            for line in raw(n).splitlines():
                if line.strip().startswith(("run:", "packaging/", "docker run", "\"pacman")) or "release.sh" in line:
                    self.assertNotIn("${{ inputs", line, f"{n}: inputs expanded inside a script line: {line}")
                    self.assertNotIn("github.event.release", line, n)

    def test_scripts_exist_and_are_executable(self):
        for s in ("check-tag.sh", "release.sh", "regress.sh", "build-binaries.sh", "build-arch.sh", "gather.sh"):
            p = os.path.join(CI, s)
            self.assertTrue(os.access(p, os.X_OK), s)
            r = subprocess.run(["sh", "-n", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, s + r.stderr)
            self.assertIn("SPDX-License-Identifier: GPL-2.0-only", open(p).read().split("\n", 3)[1])

    def test_regress_skips_no_python_test(self):
        """the tests that needed the formula or a rig-built dmzctl run on a clean checkout now (2026-11-09): nothing is ignored or deselected"""
        t = open(os.path.join(CI, "regress.sh")).read()
        self.assertNotIn("--ignore", t)
        self.assertNotIn("--deselect", t)
        self.assertNotIn("testmap", t)


class RunnerProbe(unittest.TestCase):
    def test_dispatch_only_read_only_and_never_a_rig_label(self):
        d = load("runner-probe")
        self.assertEqual(list(d["on"]), ["workflow_dispatch"])
        self.assertEqual(set(d["jobs"]), {"docker-label", "docker-arch", "git-ci-0"})
        self.assertEqual(labels(d), {"docker", "git-ci-0"})
        self.assertFalse(labels(d) & RIG_LABELS)
        t = raw("runner-probe")
        self.assertNotIn("secrets.", t)
        self.assertNotIn("uses:", t)                     # no checkout, no action: nothing is written anywhere
        for word in ("rig-suite", "ci_run.py", "DMZ_CI_REPO", "git push", "release.sh"):
            self.assertNotIn(word, t)
        for name, job in d["jobs"].items():
            self.assertTrue(job["continue-on-error"], name)         # one failing label must not hide the other
        self.assertEqual(d["jobs"]["docker-arch"]["container"]["image"], ARCH_IMAGE)

    def test_every_probe_step_is_valid_shell_and_never_fails_on_a_missing_tool(self):
        for name, job in load("runner-probe")["jobs"].items():
            for st in job["steps"]:
                r = subprocess.run(["sh", "-n"], input=st["run"], text=True, capture_output=True)
                self.assertEqual(r.returncode, 0, name + r.stderr)
                self.assertIn("set +e", st["run"], name)
                self.assertTrue(st["run"].rstrip().endswith("exit 0"), name)
                # a backtick inside double quotes would run a command: the probe only reads
                for line in st["run"].splitlines():
                    if line.strip().startswith("echo") and '"' in line:
                        self.assertNotIn("`", line, name + ": " + line)


class Gather(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def run_gather(self):
        return subprocess.run([os.path.join(CI, "gather.sh"), os.path.join(self.d, "a"), os.path.join(self.d, "out")], capture_output=True, text=True)

    def test_collects_packages_and_tarballs_and_writes_a_sorted_checking_sums_file(self):
        for rel in ("x/dmzd-1.pkg.tar.zst", "y/dmzd-1-linux-amd64.tar.gz", "z/dmzd_1_amd64.deb", "z/dmzd-1.rpm", "z/notes.txt"):
            p = os.path.join(self.d, "a", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write(rel)
        r = self.run_gather()
        self.assertEqual(r.returncode, 0, r.stderr)
        got = sorted(os.listdir(os.path.join(self.d, "out")))
        self.assertEqual(got, ["SHA256SUMS", "dmzd-1-linux-amd64.tar.gz", "dmzd-1.pkg.tar.zst", "dmzd-1.rpm", "dmzd_1_amd64.deb"])
        self.assertNotIn("notes.txt", got)
        names = [ln.split()[-1] for ln in open(os.path.join(self.d, "out", "SHA256SUMS")).read().splitlines()]
        self.assertEqual(names, sorted(names))
        self.assertNotIn("SHA256SUMS", names)
        c = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=os.path.join(self.d, "out"), capture_output=True, text=True)
        self.assertEqual(c.returncode, 0, c.stdout + c.stderr)

    def test_a_second_run_is_the_same_and_an_empty_artifact_dir_is_refused(self):
        os.makedirs(os.path.join(self.d, "a"))
        r = self.run_gather()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no release files", r.stderr)
        open(os.path.join(self.d, "a", "p.pkg.tar.zst"), "w").write("p")
        self.run_gather()
        first = open(os.path.join(self.d, "out", "SHA256SUMS")).read()
        self.run_gather()
        self.assertEqual(first, open(os.path.join(self.d, "out", "SHA256SUMS")).read())


class BuildArch(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "as root the script would create a user")
    def test_refuses_to_run_as_a_normal_user(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, "packaging", "arch"))
        open(os.path.join(d, "packaging", "arch", "PKGBUILD"), "w").write("pkgname=x\n")
        r = subprocess.run([os.path.join(CI, "build-arch.sh"), "out"], cwd=d, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("as root inside the container", r.stderr)

    def test_refuses_outside_the_repository_root(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        r = subprocess.run([os.path.join(CI, "build-arch.sh"), "out"], cwd=d, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("repository root", r.stderr)


class CheckTag(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.vf = os.path.join(self.d, "version.go")
        with open(self.vf, "w") as fh:
            fh.write('package version\n\nvar Version = "1.13.0"\n')

    def run_tag(self, tag):
        return subprocess.run([os.path.join(CI, "check-tag.sh"), tag], env={**os.environ, "VERSION_FILE": self.vf}, capture_output=True, text=True)

    def test_matches(self):
        for tag in ("v1.13.0", "v1.13.0-rc1"):
            r = self.run_tag(tag)
            self.assertEqual(r.returncode, 0, tag + r.stderr)

    def test_mismatch_is_refused_loudly(self):
        for tag in ("v1.13.1", "v1.12.0", "1.13.0", "v1.13.0x", "v1.13", "v1.13.0-"):
            r = self.run_tag(tag)
            self.assertNotEqual(r.returncode, 0, tag)
            self.assertIn("check-tag:", r.stderr)

    def test_a_webbs_tag_needs_its_prefix_and_the_same_version(self):
        """R-WEB-27: an out-of-cycle dmzd-webbs release is tagged webbs-vX.Y.Z; TAG_PREFIX says so, and the version must still be the source's."""
        env = {**os.environ, "VERSION_FILE": self.vf, "TAG_PREFIX": "webbs-"}
        run = lambda tag, e=env: subprocess.run([os.path.join(CI, "check-tag.sh"), tag], env=e, capture_output=True, text=True)
        self.assertEqual(run("webbs-v1.13.0").returncode, 0)
        self.assertEqual(run("webbs-v1.13.0-rc1").returncode, 0)
        for bad in ("v1.13.0", "webbs-v1.13.1", "webbs-1.13.0"):
            r = run(bad)
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertIn("check-tag:", r.stderr)
        plain = {**os.environ, "VERSION_FILE": self.vf}
        self.assertNotEqual(run("webbs-v1.13.0", plain).returncode, 0, "without TAG_PREFIX a webbs tag is not a release tag")

    def test_the_real_version_file_parses(self):
        v = subprocess.run([os.path.join(CI, "check-tag.sh"), "v0.0.0"], cwd=ROOT, capture_output=True, text=True)
        self.assertIn("does not match the source version", v.stderr)        # parsed it, found it different

    def test_git_checks(self):
        g = os.path.join(self.d, "repo")
        os.mkdir(g)
        def git(*a):
            return subprocess.run(["git", "-C", g, "-c", "user.email=t@t", "-c", "user.name=t", *a], capture_output=True, text=True, check=True)
        git("init", "-q")
        shutil.copy(self.vf, os.path.join(g, "version.go"))
        git("add", "."); git("commit", "-qm", "x"); git("tag", "v1.13.0")
        env = {**os.environ, "VERSION_FILE": os.path.join(g, "version.go")}
        run = lambda: subprocess.run([os.path.join(CI, "check-tag.sh"), "v1.13.0", "--git"], cwd=g, env=env, capture_output=True, text=True)
        self.assertEqual(run().returncode, 0, run().stderr)
        open(os.path.join(g, "dirty"), "w").write("x")
        r = run(); self.assertNotEqual(r.returncode, 0); self.assertIn("not clean", r.stderr)
        os.remove(os.path.join(g, "dirty"))
        with open(os.path.join(g, "version.go"), "a") as fh:
            fh.write("// later\n")
        git("commit", "-qam", "later")
        r = run(); self.assertNotEqual(r.returncode, 0); self.assertIn("not the checked-out commit", r.stderr)


class ReleaseScript(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.state = os.path.join(self.d, "state")
        self.files = os.path.join(self.d, "files")
        os.mkdir(self.files)
        self.vf = os.path.join(self.d, "version.go")
        with open(self.vf, "w") as fh:
            fh.write('package version\n\nvar Version = "1.13.0"\n')
        for name, body in (("dmzd-1.13.0-1-x86_64.pkg.tar.zst", b"pkg-one"), ("dmzd-1.13.0-linux-amd64.tar.gz", b"tarball")):
            with open(os.path.join(self.files, name), "wb") as fh:
                fh.write(body)
        self.sums()
        self.env = {**os.environ, "CURL": FAKE, "FAKE_STATE": self.state, "FAKE_TOKEN": TOKEN, "DMZD_RELEASE_TOKEN": TOKEN,
                    "VERSION_FILE": self.vf, "FORGEJO_URL": "http://fake.invalid", "GITHUB_REPOSITORY": "Firewallers/dmzd", "FAKE_BASE": "http://fake.invalid"}

    def sums(self, d=None):
        d = d or self.files
        subprocess.run("sha256sum $(ls | grep -v SHA256SUMS) > SHA256SUMS", shell=True, cwd=d, check=True)

    def rel(self, *args, env=None, cwd=None):
        return subprocess.run([os.path.join(CI, "release.sh"), *args], env=env or self.env, cwd=cwd or self.d, capture_output=True, text=True)

    def st(self):
        with open(os.path.join(self.state, "state.json")) as fh:
            return json.load(fh)

    def calls(self):
        p = os.path.join(self.state, "calls.log")
        return [json.loads(x) for x in open(p)] if os.path.exists(p) else []

    def publish(self):
        s = self.st()
        for r in s["releases"]:
            r["draft"] = False
        with open(os.path.join(self.state, "state.json"), "w") as fh:
            json.dump(s, fh)

    def test_draft_is_created_once_and_a_second_run_changes_nothing(self):
        r = self.rel("draft", "v1.13.0", self.files)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        s = self.st()
        self.assertEqual(len(s["releases"]), 1)
        self.assertTrue(s["releases"][0]["draft"])
        self.assertEqual(sorted(a["name"] for a in s["releases"][0]["assets"]), sorted(os.listdir(self.files)))
        before = json.dumps(self.st()["releases"][0]["assets"])
        r2 = self.rel("draft", "v1.13.0", self.files)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(len(self.st()["releases"]), 1)
        self.assertEqual(json.dumps(self.st()["releases"][0]["assets"]), before)
        self.assertIn("is attached already", r2.stdout)
        self.assertTrue(self.st()["releases"][0]["draft"])

    def test_a_prerelease_tag_makes_a_prerelease_draft(self):
        r = self.rel("draft", "v1.13.0-rc1", self.files)
        self.assertEqual(r.returncode, 0, r.stderr)
        rel = self.st()["releases"][0]
        self.assertTrue(rel["prerelease"])
        self.assertTrue(rel["draft"])

    def test_a_webbs_tag_makes_a_webbs_draft(self):
        """R-WEB-27: TAG_PREFIX=webbs- drafts webbs-vX.Y.Z as a normal (not pre-) release named for dmzd-webbs."""
        env = {**self.env, "TAG_PREFIX": "webbs-"}
        r = self.rel("draft", "webbs-v1.13.0", self.files, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        rel = self.st()["releases"][0]
        self.assertEqual(rel["tag_name"], "webbs-v1.13.0")
        self.assertTrue(rel["draft"])
        self.assertFalse(rel["prerelease"], "the dash of the prefix is not a pre-release suffix")
        self.assertIn("dmzd-webbs 1.13.0", rel["body"])

    def test_version_mismatch_is_refused_and_nothing_is_called(self):
        r = self.rel("draft", "v1.14.0", self.files)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not match", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_sha256sums_mismatch_is_refused_before_any_upload(self):
        with open(os.path.join(self.files, "dmzd-1.13.0-linux-amd64.tar.gz"), "wb") as fh:
            fh.write(b"tampered")
        r = self.rel("draft", "v1.13.0", self.files)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not match", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_a_missing_sums_file_is_refused(self):
        os.remove(os.path.join(self.files, "SHA256SUMS"))
        r = self.rel("draft", "v1.13.0", self.files)
        self.assertNotEqual(r.returncode, 0)

    def test_a_published_release_is_never_touched(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        self.publish()
        n = len(self.calls())
        r = self.rel("draft", "v1.13.0", self.files)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PUBLISHED release", r.stderr)
        writes = [c for c in self.calls()[n:] if any(a in ("POST", "PATCH", "DELETE") for a in c["argv"])]
        self.assertEqual(writes, [])

    def test_a_changed_file_is_refused_unless_replace_is_set(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        with open(os.path.join(self.files, "dmzd-1.13.0-linux-amd64.tar.gz"), "wb") as fh:
            fh.write(b"a different, longer tarball")
        self.sums()
        r = self.rel("draft", "v1.13.0", self.files)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REPLACE_ASSETS=1", r.stderr)
        r = self.rel("draft", "v1.13.0", self.files, env={**self.env, "REPLACE_ASSETS": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        sizes = {a["name"]: a["size"] for a in self.st()["releases"][0]["assets"]}
        self.assertEqual(sizes["dmzd-1.13.0-linux-amd64.tar.gz"], len(b"a different, longer tarball"))

    def test_the_token_is_never_in_argv_or_output_and_always_in_the_config_file(self):
        outs = [self.rel("draft", "v1.13.0", self.files)]
        self.publish()
        outs.append(self.rel("fetch", "v1.13.0", os.path.join(self.d, "pub")))
        outs.append(self.rel("registry", "v1.13.0", os.path.join(self.d, "pub")))
        outs.append(self.rel("--dry-run", "draft", "v1.13.0", self.files))
        for r in outs:
            self.assertNotIn(TOKEN, r.stdout)
            self.assertNotIn(TOKEN, r.stderr)
        calls = self.calls()
        self.assertTrue(calls)
        for c in calls:
            self.assertNotIn(TOKEN, " ".join(c["argv"]))
            self.assertTrue(c["token_in_config"], c)

    def test_dry_run_without_a_token_makes_no_call_and_prints_the_writes(self):
        env = {k: v for k, v in self.env.items() if k != "DMZD_RELEASE_TOKEN"}
        r = self.rel("--dry-run", "draft", "v1.13.0", self.files, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), [])
        self.assertIn("DRY-RUN POST http://fake.invalid/api/v1/repos/Firewallers/dmzd/releases", r.stdout)
        self.assertIn("token ****", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.state, "state.json")))

    def test_dry_run_with_a_token_only_reads(self):
        r = self.rel("--dry-run", "draft", "v1.13.0", self.files)
        self.assertEqual(r.returncode, 0, r.stderr)
        for c in self.calls():
            self.assertNotIn("POST", c["argv"])
            self.assertNotIn("PATCH", c["argv"])
        self.assertEqual(self.st()["releases"], [])

    def test_a_real_run_needs_the_token(self):
        env = {k: v for k, v in self.env.items() if k != "DMZD_RELEASE_TOKEN"}
        r = self.rel("draft", "v1.13.0", self.files, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DMZD_RELEASE_TOKEN is not set", r.stderr)

    def test_fetch_refuses_a_draft_and_verifies_a_published_release(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        out = os.path.join(self.d, "pub")
        r = self.rel("fetch", "v1.13.0", out)
        self.assertNotEqual(r.returncode, 0)
        self.publish()
        r = self.rel("fetch", "v1.13.0", out)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(sorted(os.listdir(out)), sorted(os.listdir(self.files)))

    def test_fetch_refuses_assets_that_do_not_match_sha256sums(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        self.publish()
        s = self.st()
        h = [a for a in s["releases"][0]["assets"] if a["name"].endswith(".tar.gz")][0]["blob"]
        with open(os.path.join(self.state, "blobs", h), "wb") as fh:
            fh.write(b"swapped after upload")
        r = self.rel("fetch", "v1.13.0", os.path.join(self.d, "pub"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not match", r.stderr)

    def test_registry_uploads_then_a_second_run_is_idempotent(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        self.publish()
        pub = os.path.join(self.d, "pub")
        self.assertEqual(self.rel("fetch", "v1.13.0", pub).returncode, 0)
        r = self.rel("registry", "v1.13.0", pub)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        s = self.st()
        self.assertEqual(sorted(s["generic"]), sorted(f"dmzd/1.13.0/{f}" for f in os.listdir(pub)))
        self.assertEqual([a["name"] for a in s["arch"]], ["dmzd-1.13.0-1-x86_64.pkg.tar.zst"])
        r2 = self.rel("registry", "v1.13.0", pub)
        self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
        self.assertIn("identical", r2.stdout)
        self.assertIn("skipped", r2.stdout)
        self.assertEqual(len(self.st()["arch"]), 1)

    def test_webbs_registry_upload_goes_to_the_stable_arch_group_only(self):
        """R-WEB-27: publish.yml sets TAG_PREFIX=webbs- and ARCH_ONLY=1: the package reaches the stable Arch group (dmzd), nothing the generic registry."""
        d = os.path.join(self.d, "webbs")
        os.mkdir(d)
        for name in ("dmzd-webbs-1.13.0-1-x86_64.pkg.tar.zst", "dmzd-webbs-1.13.0-1-x86_64.pkg.tar.zst.sig"):
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(b"webbs")
        self.sums(d)
        r = self.rel("registry", "webbs-v1.13.0", d, env={**self.env, "TAG_PREFIX": "webbs-", "ARCH_ONLY": "1"})
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        s = self.st()
        self.assertEqual([a["name"] for a in s["arch"]], ["dmzd-webbs-1.13.0-1-x86_64.pkg.tar.zst"])
        self.assertFalse(s["generic"])
        puts = [c for c in self.calls() if "/arch/" in json.dumps(c)]
        self.assertTrue(puts)
        self.assertTrue(all(c["argv"][-1].endswith("/api/packages/Firewallers/arch/dmzd") for c in puts), puts)   # the stable group, never dmzd-testing
        # without the prefix the tag is refused
        r = self.rel("registry", "webbs-v1.13.0", d)
        self.assertNotEqual(r.returncode, 0)

    def test_registry_never_sends_a_sig_to_the_arch_registry_but_keeps_it_in_generic(self):
        # Q-PKG-7: Forgejo's Arch endpoint unpacks every upload as a package (a bare .sig is HTTP 400) and signs the package itself
        d = os.path.join(self.d, "withsig")
        os.mkdir(d)
        for name, body in (("dmzd-1.13.0-1-x86_64.pkg.tar.zst", b"pkg-one"), ("dmzd-1.13.0-1-x86_64.pkg.tar.zst.sig", b"sig-one")):
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(body)
        self.sums(d)
        r = self.rel("registry", "v1.13.0", d)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        s = self.st()
        self.assertEqual([a["name"] for a in s["arch"]], ["dmzd-1.13.0-1-x86_64.pkg.tar.zst"])
        self.assertIn("dmzd/1.13.0/dmzd-1.13.0-1-x86_64.pkg.tar.zst.sig", s["generic"])
        arch_puts = [c for c in self.calls() if "/arch/" in json.dumps(c)]
        self.assertTrue(arch_puts)
        self.assertFalse([c for c in arch_puts if ".sig" in json.dumps(c)], arch_puts)
        self.assertNotIn("arch: uploaded dmzd-1.13.0-1-x86_64.pkg.tar.zst.sig", r.stdout)

    def test_registry_refuses_a_generic_file_that_differs_unless_replace_is_set(self):
        self.assertEqual(self.rel("draft", "v1.13.0", self.files).returncode, 0)
        self.publish()
        pub = os.path.join(self.d, "pub")
        self.assertEqual(self.rel("fetch", "v1.13.0", pub).returncode, 0)
        self.assertEqual(self.rel("registry", "v1.13.0", pub).returncode, 0)
        with open(os.path.join(pub, "dmzd-1.13.0-linux-amd64.tar.gz"), "wb") as fh:
            fh.write(b"changed")
        self.sums(pub)
        r = self.rel("registry", "v1.13.0", pub)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REPLACE_PACKAGES=1", r.stderr)
        r = self.rel("registry", "v1.13.0", pub, env={**self.env, "REPLACE_PACKAGES": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_summary_prints_the_pacman_and_curl_lines(self):
        r = self.rel("summary", "v1.13.0", self.files)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[firewallers]", r.stdout)
        self.assertIn("Server = http://fake.invalid/api/packages/Firewallers/arch/dmzd/$arch", r.stdout)
        self.assertIn("curl -LO http://fake.invalid/Firewallers/dmzd/releases/download/v1.13.0/dmzd-1.13.0-linux-amd64.tar.gz", r.stdout)



class Rig1bTakeover(unittest.TestCase):
    """rig-1b-takeover.yml: dispatch only, hosta-2 only, its own concurrency group, the safety-first steps in order."""

    def test_dispatch_only_on_hosta_2_in_the_rig_1b_group(self):
        d = load("rig-1b-takeover")
        self.assertEqual(list(d["on"]), ["workflow_dispatch"])
        self.assertEqual(d["concurrency"]["group"], "rig-1b")
        self.assertFalse(d["concurrency"]["cancel-in-progress"])
        (job,) = d["jobs"].values()
        self.assertEqual(job["runs-on"], "rig1b-hosta")
        self.assertEqual(job["timeout-minutes"], 60)
        self.assertNotIn("matrix", job.get("strategy", {}))
        self.assertNotIn("hostb", raw("rig-1b-takeover").replace("# ", "").split("\njobs:")[1])

    def test_steps_fetch_install_build_run_in_order(self):
        (job,) = load("rig-1b-takeover")["jobs"].values()
        cmds = [s["run"] for s in job["steps"]]
        self.assertEqual(len(cmds), 5)
        self.assertIn("http.extraHeader", cmds[0])
        self.assertIn("netheal.py install", cmds[1])            # the healer first: a node that loses its route comes back by itself
        self.assertIn("migrate_flow.py install", cmds[2])
        self.assertIn("takeover_flow.py build", cmds[3])
        self.assertIn("takeover_flow.py run", cmds[4])
        self.assertTrue(job["steps"][4]["env"]["CI_URL"])
        for w in ("uses:", "secrets."):
            self.assertNotIn(w, raw("rig-1b-takeover"))

    def test_the_script_arms_the_safety_net_before_the_scenario(self):
        t = open(os.path.join(ROOT, "tests", "rig", "takeover_flow.py")).read()
        self.assertLess(t.index("arm_safety(st)"), t.index("scenario(st, orig, target)"))
        self.assertIn("--on-active=35m", t)
        self.assertIn("T1.end.reachable", t)


class Rig1bProvision(unittest.TestCase):
    """rig-1b-provision.yml and rig-1b-reboot-check.yml: the M2 reboot (P3 arms it, the node checks itself at boot, the second workflow reports)."""

    def test_provision_passes_the_reboot_choice_and_says_the_node_reboots(self):
        d = load("rig-1b-provision")
        self.assertEqual(d["on"]["workflow_dispatch"]["inputs"]["reboot"]["default"], "no")      # a reboot is opted into, never a default
        (job,) = d["jobs"].values()
        last = job["steps"][-1]
        self.assertIn("provision_flow.py run", last["run"])
        self.assertEqual(last["env"]["RIG_REBOOT"], "${{ inputs.reboot || 'no' }}")
        self.assertIn("THE NODE REBOOTS", raw("rig-1b-provision"))

    def test_reboot_check_is_dispatch_only_on_the_same_node_group_and_only_reports(self):
        p, c = load("rig-1b-provision"), load("rig-1b-reboot-check")
        self.assertEqual(list(c["on"]), ["workflow_dispatch"])
        self.assertEqual(c["concurrency"]["group"], p["concurrency"]["group"])
        self.assertFalse(c["concurrency"]["cancel-in-progress"])
        (job,) = c["jobs"].values()
        (pjob,) = p["jobs"].values()
        self.assertEqual(job["runs-on"], pjob["runs-on"])
        cmds = [s["run"] for s in job["steps"]]
        self.assertEqual(len(cmds), 2)
        self.assertIn("http.extraHeader", cmds[0])
        self.assertIn("provision_flow.py reboot-report", cmds[1])
        for w in ("uses:", "secrets.", "takeover", "reboot\n", "systemctl"):
            self.assertNotIn(w, raw("rig-1b-reboot-check").split("\njobs:")[1])


class PinTests(unittest.TestCase):
    """S-14: every action is pinned by a full commit SHA and no workflow uses a floating `latest` image."""

    def test_actions_are_pinned_by_sha_and_images_are_dated(self):
        import re
        for f in sorted(glob.glob(os.path.join(WF, "*.yml"))):
            text = open(f).read()
            for m in re.finditer(r"^\s*-?\s*uses:\s*(\S+)", text, re.M):
                ref = m.group(1)
                self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", f"{os.path.basename(f)}: {ref} is not pinned by commit SHA")
            for m in re.finditer(r"(?:image:|docker run\b.*?)\s*(\S*:latest)\b", text):
                self.fail(f"{os.path.basename(f)}: floating image {m.group(1)}")


if __name__ == "__main__":
    unittest.main()
