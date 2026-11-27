# SPDX-License-Identifier: GPL-2.0-only
"""tools/pve-inventory.sh: the Proxmox host collector stays read-only (docs/ci/PROXMOX-TUNING.md). The owner runs it on a hypervisor that carries
other VMs, so it must never call a command that changes the host."""
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "pve-inventory.sh")

# Commands or forms that change a host. Each is refused anywhere in the script's code (comments are left out).
MUTATING = [
    r"\bqm\s+(set|start|stop|shutdown|reboot|migrate|destroy|create|resize|move)", r"\bpct\s+(set|start|stop|create|destroy)",
    r"\bpvesh\s+(set|create|delete)", r"\bsystemctl\s+(start|stop|restart|reload|enable|disable|mask)", r"\bsysctl\s+-w",
    r"\bethtool\s+-(L|K|G|C|s|A|X|N)\b", r"\bip\s+(link|addr|route)\s+(set|add|del|change|replace|flush)", r"\btaskset\s+-c?p\s+[0-9][0-9,-]*\s+\S",
    r"\bbridge\s+\S+\s+(add|del|set)", r"\bnft\s+(add|delete|flush|-f)", r"\biptables\s+-[AIDF]", r"\bpve-firewall\s+(start|stop|restart)",
    r">\s*/(proc|sys|etc)/", r"\bmodprobe\b", r"\brmmod\b",
]


def code_lines():
    for ln in open(SCRIPT):
        s = ln.strip()
        if s and not s.startswith("#"):
            yield s


class PveInventory(unittest.TestCase):
    def test_syntax(self):
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)
        if shutil.which("shellcheck"):
            r = subprocess.run(["shellcheck", "-S", "warning", SCRIPT], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_never_calls_a_command_that_changes_the_host(self):
        for ln in code_lines():
            for pat in MUTATING:
                self.assertIsNone(re.search(pat, ln), f"{pat!r} in: {ln}")

    def test_the_pattern_list_catches_what_it_should(self):
        for bad in ("qm set 101 --cores 4", "ethtool -L eno1 combined 4", "echo 2 > /proc/irq/30/smp_affinity_list", "systemctl stop irqbalance",
                    "taskset -cp 0-3 1234"):
            self.assertTrue(any(re.search(p, bad) for p in MUTATING), bad)
        for good in ("ethtool -l eno1", "taskset -cp 1234", "systemctl is-active irqbalance", "qm config 101"):
            self.assertFalse(any(re.search(p, good) for p in MUTATING), good)

    def test_secrets_are_blanked_and_arguments_checked(self):
        script = open(SCRIPT).read()
        self.assertIn("cipassword|sshkeys", script)
        self.assertNotIn("/etc/pve/priv", script)
        r = subprocess.run(["bash", SCRIPT, "--sample", "ten"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("whole seconds", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "the refusal is for a non-root user")
    def test_refuses_without_root(self):
        r = subprocess.run(["bash", SCRIPT, "--out", "/nonexistent"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("run as root", r.stderr)


if __name__ == "__main__":
    unittest.main()
