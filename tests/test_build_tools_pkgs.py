"""dmzd-tools for the other Linuxes (packaging/ci/build-tools-pkgs.sh, docs/install/INSTALL-OTHER.md): the .deb holds the workstation files and
the testing version sorts below the release; the guide and the CI install job name the same registry keys."""
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SCRIPT = os.path.join(ROOT, "packaging", "ci", "build-tools-pkgs.sh")


def members(deb):
    """The ar members of a .deb, in order, with their bytes (ar's common format, as `ar rc` writes it)."""
    out, data = [], open(deb, "rb").read()
    assert data[:8] == b"!<arch>\n", "not an ar archive"
    i = 8
    while i < len(data):
        name, size = data[i:i + 16].decode().strip().rstrip("/"), int(data[i + 48:i + 58].decode().strip())
        out.append((name, data[i + 60:i + 60 + size]))
        i += 60 + size + (size & 1)
    return out


@unittest.skipUnless(shutil.which("go") and shutil.which("ar"), "needs go and ar")
class Deb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp()
        env = dict(os.environ, ARCHES="amd64", PATH=os.environ["PATH"])
        env.pop("NEED_RPM", None)
        r = subprocess.run([SCRIPT, "1.40.100", "7", cls.out], cwd=ROOT, env=env, capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, r.stderr

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def deb(self):
        return os.path.join(self.out, "dmzd-tools_1.40.100~t7_amd64.deb")

    def test_members_and_control(self):
        m = members(self.deb())
        self.assertEqual([n for n, _ in m], ["debian-binary", "control.tar.gz", "data.tar.gz"])
        self.assertEqual(m[0][1], b"2.0\n")
        p = os.path.join(self.out, "control.tar.gz")
        open(p, "wb").write(m[1][1])
        with tarfile.open(p) as t:
            control = t.extractfile("control").read().decode()
            self.assertIn("md5sums", t.getnames())
        for want in ("Package: dmzd-tools\n", "Version: 1.40.100~t7\n", "Architecture: amd64\n", "Depends: openssh-client\n"):
            self.assertIn(want, control)

    def test_the_workstation_files_only(self):
        p = os.path.join(self.out, "data.tar.gz")
        open(p, "wb").write(members(self.deb())[2][1])
        with tarfile.open(p) as t:
            names = {n.lstrip("./") for n in t.getnames()}
            mode = {n.lstrip("./"): t.getmember(n).mode for n in t.getnames()}
            owners = {(t.getmember(n).uid, t.getmember(n).gid) for n in t.getnames()}
        for want in ("usr/bin/dmzctl", "usr/bin/dmz-mcp", "usr/share/bash-completion/completions/dmzctl", "usr/share/doc/dmzd-tools/MCP.md",
                     "usr/share/dmzd-tools/skills/dmzd-gateway/SKILL.md"):
            self.assertIn(want, names)
        self.assertEqual(mode["usr/bin/dmzctl"] & 0o777, 0o755)
        self.assertEqual(owners, {(0, 0)})
        for box_only in ("etc/profile.d/dmz-motd.sh", "usr/lib/dmz/installer-shell", "usr/lib/systemd/system/dmz-provision-resume.service"):
            self.assertNotIn(box_only, names)


class Versions(unittest.TestCase):
    def test_a_testing_build_sorts_below_the_release(self):
        if not shutil.which("dpkg"):
            self.skipTest("needs dpkg")
        self.assertEqual(subprocess.run(["dpkg", "--compare-versions", "1.40.100~t7", "lt", "1.40.100"]).returncode, 0)

    def test_build_must_be_a_number(self):
        r = subprocess.run([SCRIPT, "1.40.100", "x", tempfile.mkdtemp()], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("BUILD must be a number", r.stderr)


class Keys(unittest.TestCase):
    def test_guide_and_ci_name_the_same_registry_keys(self):
        guide = open(os.path.join(ROOT, "docs", "install", "INSTALL-OTHER.md")).read()
        wf = open(os.path.join(ROOT, ".forgejo", "workflows", "testing.yml")).read()
        fps = set(re.findall(r"\b[0-9A-F]{40}\b", guide))
        self.assertEqual(len(fps), 2, fps)
        for fp in fps:
            self.assertIn(fp, wf)
        self.assertIn("dmzd-testing main", guide)
        for line in ("gpgcheck=0", "repo_gpgcheck=1", "baseurl=https://git.ashbyte.com/api/packages/Firewallers/rpm/dmzd-testing"):
            self.assertIn(line, guide)                      # the registry signs repomd.xml, not the packages (run 827)
        self.assertIn("repo_gpgcheck=1", wf)
        self.assertIn("debian dmzd-testing main", wf)


if __name__ == "__main__":
    unittest.main()
