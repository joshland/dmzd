# SPDX-License-Identifier: GPL-2.0-only
"""packaging/ci/prepare-ci-node.sh: the root-mode preparation of a CI node (the Go module and build caches, the CI image, the runner config lines).
Run here without root, against a temporary cache directory and with no Docker: `plan` and `runner` only print, `cache` makes directories."""
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "packaging", "ci", "prepare-ci-node.sh")
DOCKERFILE = os.path.join(ROOT, "packaging", "ci", "Dockerfile.ci")


def run(*args, cache, env=None, host="git-ci-0"):
    e = dict(os.environ, DMZD_CI_CACHE=cache, DMZD_CI_PREP_ROOT_CHECK="0", DMZD_CI_HOSTNAME=host)
    e.update(env or {})
    return subprocess.run(["sh", SCRIPT, *args], capture_output=True, text=True, env=e, timeout=60)


class PrepareCINode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = os.path.join(self.tmp.name, "ci-cache")

    def tearDown(self):
        self.tmp.cleanup()

    def test_script_is_executable_shell(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        self.assertEqual(subprocess.run(["sh", "-n", SCRIPT]).returncode, 0)

    def test_plan_changes_nothing_and_names_every_step(self):
        r = run("plan", cache=self.cache)
        self.assertEqual(r.returncode, 0, r.stderr)
        for word in ("host", "cache", "image", "runner", self.cache + "/gomod", self.cache + "/gobuild"):
            self.assertIn(word, r.stdout)
        self.assertFalse(os.path.exists(self.cache), "plan must not create anything")

    def test_cache_makes_the_two_directories_and_is_idempotent(self):
        for _ in range(2):
            r = run("cache", cache=self.cache)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "gomod")))
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "gobuild")))

    def test_runner_prints_the_mounts_the_go_tool_looks_in(self):
        r = run("runner", cache=self.cache)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"-v {self.cache}/gomod:/root/go/pkg/mod", r.stdout)
        self.assertIn(f"-v {self.cache}/gobuild:/root/.cache/go-build", r.stdout)
        self.assertIn("valid_volumes", r.stdout)
        self.assertIn(self.cache + "/**", r.stdout)

    def test_applying_needs_root_unless_told_otherwise(self):
        e = dict(os.environ, DMZD_CI_CACHE=self.cache)
        e.pop("DMZD_CI_PREP_ROOT_CHECK", None)
        r = subprocess.run(["sh", SCRIPT, "cache"], capture_output=True, text=True, env=e, timeout=60)
        if os.geteuid() != 0:
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("root", r.stderr)
            self.assertFalse(os.path.exists(self.cache))

    def test_a_rig_node_is_refused_every_step_that_changes_it(self):
        # rig nodes run host-mode jobs: no docker, no CI image, no job-container caches (owner, 2026-11-17)
        for host in ("hosta", "hostb-2", "cli1", "cliw", "clic", "sa-a", "sa-cli", "dmz-testhosta-2.ashbyte.com", "rig1-hosta", "rig2-host", "rig1-cli", "rig2-isp", "rig-sa-a", "rig-sa-isp", "rig1b-hostb"):
            for step in ("host", "cache", "image", "all", "prune"):
                r = run(step, cache=self.cache, host=host)
                self.assertNotEqual(r.returncode, 0, f"{host} {step}")
                self.assertIn("rig node", r.stderr)
        self.assertFalse(os.path.exists(self.cache))

    def test_plan_says_docker_is_only_installed_when_asked(self):
        out = run("plan", cache=self.cache).stdout
        self.assertIn("git", out)
        self.assertIn("--docker", out)
        self.assertNotIn("pacman -S --needed docker git", out)

    def test_docker_is_only_in_the_host_step_with_the_flag(self):
        text = open(SCRIPT).read()
        self.assertEqual(text.count("pacman -S --noconfirm --needed docker"), 1)
        self.assertIn("--docker", text)

    def test_unknown_step_is_refused(self):
        r = run("frobnicate", cache=self.cache)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("usage", r.stderr)

    def test_the_image_is_the_packages_the_ci_jobs_install(self):
        text = open(DOCKERFILE).read()
        for pkg in ("nodejs", "git", "base-devel", "go", "zig", "python", "python-yaml", "python-pytest", "curl", "gnupg"):
            self.assertRegex(text, rf"\b{pkg}\b")
        ci = open(os.path.join(ROOT, ".forgejo", "workflows", "ci.yml")).read()
        base = [ln.split("image:")[1].strip() for ln in ci.splitlines() if "image: archlinux" in ln][0]
        self.assertIn(base, text, "the image's base must be the one ci.yml pins")


if __name__ == "__main__":
    unittest.main()
