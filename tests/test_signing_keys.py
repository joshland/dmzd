"""The public signing keys (packaging/keys): trust level, the merged keyring, and what the stable check accepts (Q-PKG-7)."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
KEYS = os.path.join(ROOT, "packaging", "keys")
MASTER = "E9FF47BC0B1C2A699DC179B866880E418BC31AE3"
REGISTRY = "22D333108EE6BE1EA7A4A4214480564A7CB251A9"
CI_KEY = "B19EC35198A6A7B4FC350A020FE39DF482D5FAF1"
HAVE_GPG = shutil.which("gpg") is not None


def gpg(home, *args, inp=None):
    return subprocess.run(["gpg", "--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "loopback", *args],
                          input=inp, capture_output=True, text=True)


def validity(home):
    """fingerprint -> validity letter of the primary keys, from gpg --with-colons --list-keys."""
    out = gpg(home, "--with-colons", "--list-keys").stdout.splitlines()
    res, cur = {}, None
    for line in out:
        f = line.split(":")
        if f[0] == "pub":
            cur = f[1]
        elif f[0] == "fpr" and cur is not None:
            res[f[9]] = cur
            cur = None
    return res


class Trusted(unittest.TestCase):
    def test_the_trusted_file_is_the_master_at_full_trust(self):
        with open(os.path.join(KEYS, "dmzd-trusted")) as fh:
            self.assertEqual(fh.read(), f"{MASTER}:5:\n")

    def test_the_forgejo_key_is_in_the_keyring_but_not_in_the_trusted_file(self):
        out = subprocess.run(["gpg", "--show-keys", "--with-colons", os.path.join(KEYS, "dmzd-keyring.asc")], capture_output=True, text=True).stdout if HAVE_GPG else ""
        if not HAVE_GPG:
            self.skipTest("gpg is not installed")
        fprs = {l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")}
        self.assertIn(REGISTRY, fprs)
        self.assertIn(MASTER, fprs)
        self.assertIn(CI_KEY, fprs)
        self.assertFalse([l for l in out.splitlines() if l.startswith(("sec:", "ssb:"))], "a secret key is in the public keyring")
        with open(os.path.join(KEYS, "dmzd-trusted")) as fh:
            self.assertNotIn(REGISTRY, fh.read())


@unittest.skipUnless(HAVE_GPG, "gpg is not installed: the pacman-key --populate emulation is skipped")
class PopulateEmulation(unittest.TestCase):
    """What `pacman-key --populate dmzd` does: import the keyring, lsign the trusted keys with the local key, import-ownertrust."""

    def populate(self, trusted_path):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(lambda: subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True))
        os.chmod(home, 0o700)
        r = gpg(home, "--passphrase", "", "--quick-generate-key", "local pacman key <local@invalid>", "ed25519", "sign", "never")
        self.assertEqual(r.returncode, 0, r.stderr)
        local = [l.split(":")[9] for l in gpg(home, "--with-colons", "--list-secret-keys").stdout.splitlines() if l.startswith("fpr:")][0]
        gpg(home, "--import", os.path.join(KEYS, "dmzd-keyring.asc"))
        # pacman-key's local key is ultimately trusted
        gpg(home, "--import-ownertrust", inp=f"{local}:6:\n")
        with open(trusted_path) as fh:
            body = fh.read()
        trusted = [l.split(":")[0] for l in body.splitlines() if l.strip()]
        for t in trusted:
            r = gpg(home, "--passphrase", "", "--quick-lsign-key", "--yes", "-u", local, t)
            self.assertEqual(r.returncode, 0, r.stderr)
        r = gpg(home, "--import-ownertrust", inp=body)
        self.assertEqual(r.returncode, 0, r.stderr)
        gpg(home, "--check-trustdb")
        return validity(home)

    def test_the_registry_key_and_the_ci_key_are_FULL_through_the_master(self):
        v = self.populate(os.path.join(KEYS, "dmzd-trusted"))
        self.assertEqual(v.get(REGISTRY), "f", v)
        self.assertEqual(v.get(CI_KEY), "f", v)

    def test_marginal_ownertrust_four_leaves_them_short_of_full(self):
        # the old file: `:4:` is MARGINAL and one marginal path is not enough (marginals-needed 3), so pacman would refuse both keys
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        bad = os.path.join(tmp, "dmzd-trusted")
        with open(bad, "w") as fh:
            fh.write(f"{MASTER}:4:\n")
        v = self.populate(bad)
        self.assertNotEqual(v.get(REGISTRY), "f", v)
        self.assertNotEqual(v.get(CI_KEY), "f", v)


class StableCheckPin(unittest.TestCase):
    """verify-signed.sh decides by the DMZD_RELEASE_FPR pin, not by what is in the key file, so extra keys (CI, Forgejo) widen nothing."""

    def script(self):
        with open(os.path.join(ROOT, "packaging", "ci", "verify-signed.sh")) as fh:
            return fh.read()

    def test_it_pins_the_primary_fingerprint_and_compares_it_with_each_signature(self):
        t = self.script()
        self.assertIn("DMZD_RELEASE_FPR", t)
        self.assertIsNotNone(re.search(r'\[ "\$got" = "\$fpr" \] \|\| die', t))
        self.assertNotIn(REGISTRY, t)

    @unittest.skipUnless(HAVE_GPG, "gpg is not installed")
    def test_a_package_signed_by_another_key_in_the_merged_keyring_is_refused(self):
        # a throwaway key is added to a copy of the merged keyring (as the Forgejo and CI keys are); signing with it must not pass the pin
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        home = os.path.join(d, "h")
        os.mkdir(home, 0o700)
        self.addCleanup(lambda: subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True))
        self.assertEqual(gpg(home, "--passphrase", "", "--quick-generate-key", "other <o@invalid>", "ed25519", "sign", "never").returncode, 0)
        other = [l.split(":")[9] for l in gpg(home, "--with-colons", "--list-keys").stdout.splitlines() if l.startswith("fpr:")][0]
        ring = os.path.join(d, "ring.asc")
        with open(ring, "w") as fh:
            with open(os.path.join(KEYS, "dmzd-keyring.asc")) as src:
                fh.write(src.read() + "\n" + gpg(home, "--armor", "--export", other).stdout)
        rel = os.path.join(d, "rel")
        os.mkdir(rel)
        pkg = os.path.join(rel, "dmzd-1.0.0-1-x86_64.pkg.tar.zst")
        with open(pkg, "wb") as fh:
            fh.write(b"pkg")
        self.assertEqual(gpg(home, "--detach-sign", "--passphrase", "", "-u", other, "-o", pkg + ".sig", pkg).returncode, 0)
        subprocess.run("sha256sum dmzd-1.0.0-1-x86_64.pkg.tar.zst dmzd-1.0.0-1-x86_64.pkg.tar.zst.sig > SHA256SUMS", shell=True, cwd=rel, check=True)
        self.assertEqual(gpg(home, "--detach-sign", "--passphrase", "", "-u", other, "-o", os.path.join(rel, "SHA256SUMS.asc"), "--armor", os.path.join(rel, "SHA256SUMS")).returncode, 0)
        for pin in (MASTER, REGISTRY):     # the pin comes from the org secret; a key that is merely in the file passes under neither
            env = {**os.environ, "DMZD_RELEASE_FPR": pin}
            r = subprocess.run([os.path.join(ROOT, "packaging", "ci", "verify-signed.sh"), rel, ring], env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("not by the pinned release key", r.stderr)


if __name__ == "__main__":
    unittest.main()
