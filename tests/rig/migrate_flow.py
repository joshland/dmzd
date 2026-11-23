#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rig 1b (hosta-2, hostb-2): the admin's way in, as a test. Stdlib only. Run as root on a node (workflow rig-1b-migrate.yml).

    migrate_flow.py install     docs/install/INSTALL-ARCH.md steps 1 and 2: trust the registry key, add [dmzd-testing], pacman -Sy dmzd dmzd-webbs
    migrate_flow.py convert     `dmzctl migrate opnsense` of a fixture export with THIS node's real MACs (ens18 = the export's vtnet0, ens19 = vtnet1, ens20 the
                                dedicated HA NIC), once with the HA link on a VLAN (the two-NIC pair of the owner's field test, Q-WEB-5) and once on a dedicated
                                NIC; `dmzctl validate` accepts both; the role names (R-MIG-13) and the ha section (R-MIG-14) are as specified; `dmzctl host check`
                                reports the node honestly.

What is NOT here yet: the takeover (it changes the node's own network under the runner), the pairing of the two nodes, and a browser or the console of dmzd-webbs.
Every check prints `TEST <id> PASS|FAIL <detail>`; the exit code is 1 if any failed.
"""
import json
import os
import subprocess
import sys

KEY_FPR = "22D333108EE6BE1EA7A4A4214480564A7CB251A9"
REPO_URL = "https://git.ashbyte.com/api/packages/Firewallers/arch"
WORK = "/var/lib/dmz-rig/migflow"
FIXTURE = "internal/migrate/opnsense/testdata/lanvlan.xml"
results = []


def rec(tid, res, detail=""):
    results.append((tid, res))
    print(f"TEST {tid} {res} {detail}", flush=True)


def sh(cmd, timeout=300):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def nic_macs(ip_link_json):
    """{ifname: mac} of the ethernet links in `ip -j link` output."""
    out = {}
    for l in json.loads(ip_link_json):
        if l.get("link_type") == "ether" and l.get("address"):
            out[l["ifname"]] = l["address"].lower()
    return out


def migrate_args(macs, ha_kind):
    """The dmzctl arguments of one conversion: the export's devices mapped to this node's NICs, the HA answers of the kind."""
    a = ["--mac", f"vtnet0={macs['ens18']}", "--mac", f"vtnet1={macs['ens19']}",
         "--ha-wan-vip", "203.0.113.3/29", "--ha-lan-vip", "10.20.0.254/24", "--ha-zone-vip", "kubernetes=10.40.0.254/24"]
    if ha_kind == "vlan":
        a += ["--ha-vlan", "99"]
    else:
        a += ["--ha-mac", macs["ens20"]]
    return a


EXPECT = {
    "common": ["- name: lan0\n  kind: ethernet", "- name: kubernetes\n  kind: vlan\n  parent: lan0", "ha:\n  enabled: true", "zones:\n      kubernetes:\n      - 10.40.0.254/24"],
    "vlan": ["- name: ha0\n  kind: vlan\n  parent: lan0\n  id: 99", "kind: vlan\n    vlan: 99"],
    "dedicated": ["name: ha0", "address: 192.168.255.1/30"],
}
FORBID = ["name: vtnet1\n", "parent: vtnet1", "name: vlan01"]


def install():
    rc, out = sh(f"curl -fsS {REPO_URL}/repository.key | pacman-key --add - && pacman-key --finger {KEY_FPR} && pacman-key --lsign-key {KEY_FPR}")
    rec("I1.key", "PASS" if rc == 0 and KEY_FPR[-16:] in out.replace(" ", "") else "FAIL", out[-160:])
    conf = open("/etc/pacman.conf").read()
    if "[dmzd-testing]" not in conf:
        with open("/etc/pacman.conf", "a") as fh:
            fh.write(f"\n[dmzd-testing]\nServer = {REPO_URL}/dmzd-testing/x86_64\n")
    rec("I2.repo", "PASS", "[dmzd-testing] in /etc/pacman.conf")
    rc, out = sh("pacman -Sy --noconfirm dmzd dmzd-keyring dmzd-webbs", timeout=900)
    rec("I3.pacman", "PASS" if rc == 0 else "FAIL", out[-200:])
    rc, out = sh("dmzctl version; dmzd-webbs --version 2>&1 | head -1")
    rec("I4.version", "PASS" if rc == 0 else "FAIL", out.replace("\n", " | ")[:200])


def convert(src_dir="."):
    os.makedirs(WORK, exist_ok=True)
    rc, raw = sh("ip -j link show")
    macs = nic_macs(raw)
    need = [n for n in ("ens18", "ens19", "ens20") if n not in macs]
    rec("C0.nics", "PASS" if not need else "FAIL", f"MACs {macs}" if not need else f"missing {need}")
    if need:
        return
    for kind in ("vlan", "dedicated"):
        out_dir = f"{WORK}/{kind}"
        rc, out = sh(["dmzctl", "migrate", "opnsense", "--in", os.path.join(src_dir, FIXTURE), "--out", out_dir, *migrate_args(macs, kind)])
        rec(f"C1.{kind}.migrate", "PASS" if rc == 0 else "FAIL", out[-200:])
        if rc != 0:
            continue
        text = open(f"{out_dir}/gateway.yml").read()
        missing = [w for w in EXPECT["common"] + EXPECT[kind] if w not in text]
        rec(f"C2.{kind}.content", "PASS" if not missing else "FAIL", "role names and the ha section as specified" if not missing else f"lacks {missing}")
        bad = [w for w in FORBID if w in text]
        rec(f"C3.{kind}.no-bsd-names", "PASS" if not bad else "FAIL", "no *Sense device name is a Linux name" if not bad else f"found {bad}")
        rc, out = sh(["dmzctl", "-c", f"{out_dir}/gateway.yml", "validate"])
        rec(f"C4.{kind}.validate", "PASS" if rc == 0 else "FAIL", out[-240:])
        rc, out = sh(["dmzctl", "-c", f"{out_dir}/gateway.yml", "host", "check"])
        fixes = [l for l in out.splitlines() if l.strip().startswith("FIX")]
        # the rig node is already managed by networkd and has its own NICs: only the file's own state is judged, not NetworkManager
        rec(f"C5.{kind}.host-check", "PASS" if not [f for f in fixes if "NetworkManager" not in f] else "FAIL", " | ".join(fixes)[:240] or "no FIX row")


def main(argv):
    if len(argv) < 2 or argv[1] not in ("install", "convert"):
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        print("migrate_flow: must run as root", file=sys.stderr)
        return 2
    {"install": install, "convert": convert}[argv[1]]()
    return 1 if any(r == "FAIL" for _, r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
