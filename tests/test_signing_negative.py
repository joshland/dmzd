"""Runs tests/signing_negative.sh (the pacman trust model in a throwaway root); skipped when pacman, gpg or user namespaces are missing (exit 77)."""
import os
import subprocess
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signing_negative.sh")


class SigningNegative(unittest.TestCase):
    def test_the_trust_model(self):
        r = subprocess.run([SCRIPT], capture_output=True, text=True, timeout=300)
        if r.returncode == 77:
            self.skipTest(r.stdout.strip())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all checks passed", r.stdout)


if __name__ == "__main__":
    unittest.main()
