"""Owner, 2026-11-25: "Any file that contains steps that require installing MCP packages should also have a clear step on how to install the repo key and
steps for updating pacman.conf on Arch." Every user guide that registers dmz-mcp or installs a dmzd package from the registry carries the key step (with
the fingerprint check) and the pacman.conf step, the same text everywhere."""
import glob
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
FPR = "22D333108EE6BE1EA7A4A4214480564A7CB251A9"
NEEDS = re.compile(r"claude mcp add|pacman -Sy dmzd")
STEPS = [
    "curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -",
    f"sudo pacman-key --finger {FPR}",
    f"sudo pacman-key --lsign-key {FPR}",
    "[dmzd-testing]",
    "Server = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64",
]


class InstallSteps(unittest.TestCase):
    def test_every_guide_that_installs_has_the_key_and_the_repository(self):
        guides = sorted(glob.glob(os.path.join(ROOT, "docs", "install", "*.md")) + glob.glob(os.path.join(ROOT, "docs", "admin", "*.md")))
        checked = []
        for g in guides:
            text = open(g).read()
            if not NEEDS.search(text):
                continue
            checked.append(os.path.basename(g))
            for step in STEPS:
                self.assertIn(step, text, f"{g}: installs a dmzd package or dmz-mcp without the step: {step}")
        for must in ("MCP.md", "FIELD-OPERATIONS.md", "INSTALL.md", "INSTALL-ARCH.md", "FIELD-RUNBOOK.md"):
            self.assertIn(must, checked)


if __name__ == "__main__":
    unittest.main()
