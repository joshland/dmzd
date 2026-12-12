#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""R-TIME-17 on Arch, Fedora and Debian: does every service and every login get TZ from the two files dmzd renders, with /etc/localtime left alone?

    python3 tests/vm/tz.py [arch] [fedora] [debian]      (default: every distro whose base image exists; no root)

Each guest boots fresh from its base image (setup.sh, setup-fedora.sh, setup-debian.sh), gets /etc/environment,
/etc/systemd/system.conf.d/10-tz.conf and /etc/profile.d/10-tz.sh as the golden of gateway-standalone has them (TZ=UTC0), is rebooted (systemd reads the manager
configuration at boot), and is checked; then the same with TZ=America/Los_Angeles (time.tz's override, the golden's text with the zone in
place of UTC0). What is checked, each a TEST line:
  service      a command the guest agent (a service) starts has TZ, and `date +%Z` gives the zone's abbreviation
  manager      systemd's DefaultEnvironment has TZ (sshd's own environment cannot be read: its process title overwrites it)
  ssh-root     an ssh login as root (key) has TZ;   ssh-user: the same as an unprivileged user
  su-l         `su -l user` from root (pam's su stack);   runuser-l: `runuser -l user`
  login        `login -f user` (the console login's pam stack, without a terminal's password prompt)
  user-manager a lingering user's `systemd --user` has TZ (it is started by user@.service, a system service)
  localtime    /etc/localtime is the same link to the same bytes before and after
"""
import hashlib
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vm  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
D = os.environ.get("DMZVM_DIR", os.path.expanduser("~/.local/dmzvm"))
GOLD = os.path.join(REPO, "reference", "golden", "gateway-standalone")
DISTROS = {  # name: (base image, guest, ssh port, sshd unit)
    "arch": ("base.qcow2", "tza", 2241, "sshd"),
    "fedora": ("base-fedora.qcow2", "tzf", 2242, "sshd"),
    "debian": ("base-debian.qcow2", "tzd", 2243, "ssh"),
}
CASES = [("UTC0", "UTC"), ("America/Los_Angeles", "PST|PDT")]
KEY = os.path.join(os.environ.get("TMPDIR", "/tmp"), "dmzvm-tz-key")
results = []
LOGIN = """import os, pty, select, time
pid, fd = pty.fork()
if pid == 0:
    os.execvp("login", ["login", "-f", "tzuser"])
buf, sent, end = b"", False, time.time() + 25
while time.time() < end:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            d = os.read(fd, 4096)
        except OSError:
            break
        if not d:
            break
        buf += d
    if not sent and time.time() > end - 20:
        os.write(fd, b"echo X$((1+1))X$TZ.; exit\\n")
        sent = True
os.write(1, buf)
"""


def rec(tid, ok, detail=""):
    results.append((tid, ok))
    print(f"TEST {tid} {'PASS' if ok else 'FAIL'} {detail}".rstrip(), flush=True)


def sh(name, script, timeout=120):
    rc, out, err = vm.run(name, ["/bin/sh", "-c", script], timeout)
    return rc, (out + err).strip()


def ssh(port, user, cmd):
    r = subprocess.run(["ssh", "-p", str(port), "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", f"{user}@127.0.0.1", cmd], capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


def golden(tz):
    out = {}
    for f, path in (("etc__environment", "/etc/environment"), ("etc__systemd__system.conf.d__10-tz.conf", "/etc/systemd/system.conf.d/10-tz.conf"),
                    ("etc__profile.d__10-tz.sh", "/etc/profile.d/10-tz.sh")):
        with open(os.path.join(GOLD, f)) as fh:
            out[path] = fh.read().replace("TZ=UTC0", "TZ=" + tz)
    if os.environ.get("TZ_FILES") == "2":   # the owner's first two files only: which logins profile.d is needed for
        out.pop("/etc/profile.d/10-tz.sh")
    return out


def reboot(name):
    _, before = sh(name, "cat /proc/sys/kernel/random/boot_id")
    sh(name, "(sleep 1; systemctl reboot) >/dev/null 2>&1 &")
    end = time.time() + 300
    while time.time() < end:
        time.sleep(5)
        if not vm.wait_agent(name, 10):
            continue
        try:
            _, now = sh(name, "cat /proc/sys/kernel/random/boot_id", 20)
        except Exception:  # noqa: BLE001 the agent going away mid-call
            continue
        if now and now != before:
            sh(name, "systemctl is-system-running --wait", 180)
            return True
    return False


def localtime(name):
    _, out = sh(name, "readlink /etc/localtime; sha256sum /etc/localtime 2>&1 | cut -c1-16")
    return out


def run(distro):
    base, name, port, sshd = DISTROS[distro]
    # no seed server on 8799: a guest with cloud-init finds no seed and keeps its own setup (the bed's server on 8765 serves the Arch seed)
    vm.start(name, os.path.join(D, base), True, http_port=8799, hostfwd=(f"tcp:127.0.0.1:{port}-:22",), lans=())
    try:
        if not vm.wait_agent(name, 600):
            rec(f"{distro}.boot", False, "no guest agent")
            return
        _, rel = sh(name, ". /etc/os-release; echo $PRETTY_NAME; uname -r")
        print(f"# {distro}: {rel}", flush=True)
        vm.put(name, KEY + ".pub", "/root/tzkey.pub")
        with open(KEY + ".login", "w") as fh:
            fh.write(LOGIN)
        vm.put(name, KEY + ".login", "/root/tzlogin.py")
        rc, out = sh(name, "id tzuser >/dev/null 2>&1 || useradd -m -s /bin/bash tzuser; for h in /root /home/tzuser; do mkdir -p $h/.ssh; "
                           "cp /root/tzkey.pub $h/.ssh/authorized_keys; done; chown -R tzuser: /home/tzuser/.ssh; chmod 700 /root/.ssh /home/tzuser/.ssh; "
                           "chmod 600 /root/.ssh/authorized_keys /home/tzuser/.ssh/authorized_keys; passwd -d tzuser >/dev/null 2>&1; "
                           "loginctl enable-linger tzuser; systemctl enable --now " + sshd + " 2>&1 | tail -1")
        lt0 = localtime(name)
        for tz, abbr in CASES:
            tag = f"{distro}.{tz.split('/')[-1]}"
            for path, text in golden(tz).items():
                local = KEY + ".f"
                with open(local, "w") as fh:
                    fh.write(text)
                sh(name, f"mkdir -p {os.path.dirname(path)}")
                vm.put(name, local, path)
            if not reboot(name):
                rec(f"{tag}.reboot", False, "the guest did not come back")
                return
            want = "TZ=" + tz
            _, out = sh(name, 'echo "TZ=$TZ"; date +%Z')
            rec(f"{tag}.service", out.split("\n")[0] == want and any(a == out.split("\n")[-1] for a in abbr.split("|")), out.replace("\n", " "))
            # systemd's own DefaultEnvironment (the 10-tz.conf drop-in, read at boot). sshd's environment cannot be read from /proc: it writes
            # its process title over that memory ("[listener] 0 of 10-100 startups"); ssh-root and ssh-user check what a login gets.
            _, out = sh(name, "systemctl show-environment")
            rec(f"{tag}.manager", want in out.split(), " ".join(w for w in out.split() if w.startswith("TZ=")) or out)
            for who in ("root", "tzuser"):
                rc, out = ssh(port, who, 'echo "TZ=$TZ"; date +%Z')
                rec(f"{tag}.ssh-{'root' if who == 'root' else 'user'}", rc == 0 and out.split("\n")[0] == want, out.replace("\n", " "))
            _, out = sh(name, "env -i PATH=/usr/bin:/bin su -l tzuser -c 'echo TZ=$TZ'")
            rec(f"{tag}.su-l", out == want, out)
            _, out = sh(name, "env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin runuser -l tzuser -c 'echo TZ=$TZ'")
            rec(f"{tag}.runuser-l", out == want, out)
            # login -f on a pty (the console login's pam stack, no password): the driver types a line once the shell is up; the terminal
            # echoes it, so the answer carries a marker only the shell computes (X2X)
            _, out = sh(name, "env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin TERM=dumb python3 /root/tzlogin.py | tr -d '\\r' | grep -o 'X2X[^.]*\\.' | tail -1", 60)
            rec(f"{tag}.login", out == f"X2X{tz}.", out or "no answer from the login shell")
            _, out = sh(name, "p=$(pgrep -u tzuser -x systemd | head -1); [ -n \"$p\" ] && tr '\\0' '\\n' < /proc/$p/environ | grep ^TZ= || echo no-user-manager")
            rec(f"{tag}.user-manager", out == want, out)
            lt = localtime(name)
            rec(f"{tag}.localtime", lt == lt0, lt.replace("\n", " "))
    finally:
        try:
            sh(name, "systemctl poweroff >/dev/null 2>&1 &", 20)
        except (OSError, ValueError, RuntimeError):
            pass  # already gone
        end = time.time() + 120
        while os.path.exists(vm.p(name, "pid")) and time.time() < end:
            time.sleep(2)
        vm.stop(name)


def main(argv):
    want = argv or [d for d, (base, *_) in DISTROS.items() if os.path.exists(os.path.join(D, base))]
    if not os.path.exists(KEY):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", KEY], check=True)
    for d in want:
        run(d)
    bad = [t for t, ok in results if not ok]
    print(f"{len(results) - len(bad)} passed, {len(bad)} failed" + (": " + " ".join(bad) if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
