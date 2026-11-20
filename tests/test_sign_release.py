"""packaging/ci/sign-release.sh offline (SIGN_OFFLINE=1) with a throwaway key: v and webbs-v tags are signed, other tags refused (R-WEB-27)."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(ROOT, "packaging", "ci", "sign-release.sh")


def fprs(env):
    out = subprocess.run(["gpg", "--batch", "--with-colons", "--list-keys"], env=env, check=True, capture_output=True, text=True).stdout
    return [ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr")]


@unittest.skipUnless(shutil.which("gpg"), "gpg is not installed")
class SignRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="gnupg-")
        os.chmod(cls.home, 0o700)
        cls.env = {**os.environ, "GNUPGHOME": cls.home}
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", "test release <t@example.invalid>", "ed25519", "cert", "never"],
                       env=cls.env, check=True, capture_output=True)
        cls.fpr = fprs(cls.env)[0]
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-add-key", cls.fpr, "ed25519", "sign", "never"], env=cls.env, check=True, capture_output=True)
        cls.sub = fprs(cls.env)[1]
        cls.pub = os.path.join(cls.home, "pub.asc")
        subprocess.run(["gpg", "--batch", "--armor", "--export", "-o", cls.pub, cls.fpr], env=cls.env, check=True)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--homedir", cls.home, "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.home, ignore_errors=True)

    def run_sign(self, tag, pkg):
        d = tempfile.mkdtemp(prefix="sign-dir-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, pkg), "wb") as fh:
            fh.write(b"package bytes")
        subprocess.run("sha256sum * > SHA256SUMS", shell=True, cwd=d, check=True)
        env = {**self.env, "SIGN_OFFLINE": "1", "DMZD_SIGN_KEY": self.sub, "DMZD_RELEASE_FPR": self.fpr, "KEYFILE": self.pub}
        env.pop("DMZD_RELEASE_TOKEN", None)
        r = subprocess.run([SCRIPT, "--yes", tag, d], env=env, capture_output=True, text=True)
        return r, d

    def test_a_release_tag_is_signed_and_verified(self):
        pkg = "dmzd-1.13.0-1-x86_64.pkg.tar.zst"
        r, d = self.run_sign("v1.13.0", pkg)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue(os.path.exists(os.path.join(d, "SHA256SUMS.asc")))
        self.assertTrue(os.path.exists(os.path.join(d, pkg + ".sig")))

    def test_a_webbs_tag_is_signed_and_verified(self):
        pkg = "dmzd-webbs-1.13.0-1-x86_64.pkg.tar.zst"
        r, d = self.run_sign("webbs-v1.13.0", pkg)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue(os.path.exists(os.path.join(d, "SHA256SUMS.asc")))
        self.assertTrue(os.path.exists(os.path.join(d, pkg + ".sig")))

    def test_other_tags_are_refused(self):
        for tag in ("x1.13.0", "webbs-1.13.0", "foo-v1.0.0", "vfoo"):
            r, _ = self.run_sign(tag, "dmzd-1-1-x86_64.pkg.tar.zst")
            self.assertNotEqual(r.returncode, 0, tag)
            if tag != "vfoo":
                self.assertIn("is not vX.Y.Z or webbs-vX.Y.Z", r.stderr, tag)


if __name__ == "__main__":
    unittest.main()
