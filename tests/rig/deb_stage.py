#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""dmzd on the Debian rig node rig-deb-a alone (docs/dev/DEBIAN-PLAN.md work item 7; Q-PKG-9). Run by `.forgejo/workflows/rig-deb-a-stage.yml` on the
node itself, as root, in host mode. Stdlib only. Prints `TEST <phase>.<id> PASS|FAIL|SKIP [deb-a] text` lines like the rig suites; the exit status is
non-zero when any check failed.

    deb_stage.py PHASE [--src DIR]

PHASE
    probe     read-only: OS, ifupdown, the WAN facts, what is installed. Changes nothing.
    install   dmzd and dmzd-features from the dmzd-testing registry (tools/dmzd-setup-debian.sh --testing), the version must be this checkout's.
    proof     adopt (the NIC names kept: the runner's connection never sees a link drop), arm the external dead-man, `dmzctl host takeover`, check the node
              (address, gateway, the forge), then `dmzctl host rollback` and check that ifupdown has the node back as `probe` saw it. Nothing is kept.
    journal   read-only: the journal of the last hours (DEB_SINCE, default -3h) about the takeover, the network and the runner, and the state now
    reset     back to ifupdown after a confirmed takeover (unmask, the takeover's rollback script, networkd off): rig use only
    stage1    the same takeover, checked, then `dmzctl host confirm`; status, doctor, the services. The dead-man is disarmed at the end.
    post      after stage1 (or a reboot): the node is managed by networkd with the same address, ifupdown masked, dmzd's services up.

Safety (nobody at the console): the management address is the WAN NIC (ens18, static ifupdown). The takeover has its own dead-man (R-CLI-52); this script
arms a second one beside it, a transient systemd timer (`deb-stage-deadman`, 20 min) that runs the takeover's rollback script, restarts ifupdown and, if the
address is still missing, puts back the address and default route `probe` recorded. A phase that ends well disarms it.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

NODE = os.environ.get("DEB_NODE", "deb-a")
WAN, LAN = os.environ.get("DEB_WAN", "ens18"), os.environ.get("DEB_LAN", "ens19")
STATE = "/var/lib/deb-stage"
FACTS = f"{STATE}/probe.json"
DEADMAN = "deb-stage-deadman"
DEADMAN_SH = "/usr/local/sbin/deb-stage-deadman.sh"
LAN_CIDR = "192.168.96.1/24"     # rig-deb's ens19 segment (a, b, cli); nothing else addresses it (docs/ci/RIG-NETWORK.md)
FAILED = []


def sh(cmd, timeout=120, check=False):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:      # a program that is not installed (dmzctl before the install phase)
        return 127, str(e)
    if check and p.returncode != 0:
        raise SystemExit(f"{cmd}: rc {p.returncode}\n{p.stdout}{p.stderr}")
    return p.returncode, (p.stdout + p.stderr).strip()


def test(phase, tid, ok, text):
    state = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
    if ok is False:
        FAILED.append(f"{phase}.{tid}")
    print(f"TEST {phase}.{tid} {state} [{NODE}] {text}", flush=True)


# ------------------------------------------------------------------ pure parts (tests/test_deb_stage.py)
def wan_facts(addr_json, route_json, nic=WAN):
    """`ip -j -4 addr show` and `ip -j -4 route show default` -> {"address": "a.b.c.d/len", "gateway": g} for NIC, or None."""
    addr = None
    for ent in addr_json or []:
        if ent.get("ifname") != nic:
            continue
        for a in ent.get("addr_info", []):
            if a.get("family") == "inet" and a.get("scope") == "global":
                addr = f'{a["local"]}/{a["prefixlen"]}'
                break
    gw = next((r.get("gateway") for r in route_json or [] if r.get("dst") == "default" and r.get("dev") == nic and r.get("gateway")), None)
    return {"address": addr, "gateway": gw} if addr else None


def keep_names(node_yml, wan=WAN, lan=LAN, lan_cidr=LAN_CIDR):
    """adopt's node.yml with the NIC names kept (no rename, so no link drop under the runner) and the stage's LAN address."""
    # the hypervisor hands the WAN NIC MTU 9100; the rig's rule is 1500 (R-DOC-1; AL-NET-1 in run 1736, as on rig-fed in run 1104): the NIC is declared as a
    # link with mtu 1500 (in dmzd.yml: wan_link) and the WAN sits on it
    m = re.search(r'(?m)^wan:\n  match: \{mac: "([^"]+)"\}\n  name: [^\n]*\n', node_yml)
    if m:
        node_yml = node_yml[:m.start()] + f'wan:\n  link: {wan}\n' + node_yml[m.end():]
    out = re.sub(r"(?m)^(\s*name:\s*)wan0\b.*$", rf"\g<1>{wan}", node_yml)
    out = re.sub(r"(?m)^(\s*name:\s*)lan0\b.*$", rf"\g<1>{lan}", out)
    return re.sub(r"(?m)^(\s*address:\s*)192\.168\.1\.1/24[ \t]*$", rf"\g<1>{lan_cidr}", out)


def wan_link(node_yml, wan=WAN):
    """The `links:` block of dmzd.yml that declares adopt's WAN NIC (by its MAC) with MTU 1500, or "" when adopt's draft has no WAN match."""
    m = re.search(r'(?m)^wan:\n  match: \{mac: "([^"]+)"\}', node_yml)
    return f'links:\n  - {{name: {wan}, kind: ethernet, match: {{mac: "{m.group(1)}"}}, mtu: 1500}}\n' if m else ""


def keep_zone(dmzd_yml, lan=LAN, upstream=()):
    """adopt's dmzd.yml with the LAN zone under the kept name, and DNS forwarding to the box's own servers (R-DNS-31: no Knot on Debian)."""
    out = re.sub(r"(?m)^  lan0:", f"  {lan}:", dmzd_yml)
    net = ".".join(LAN_CIDR.split("/")[0].split(".")[:3]) + "."
    out = out.replace("192.168.1.", net)      # adopt's DHCP range follows the stage's LAN address (keep_names)
    # the management path is the WAN NIC and the runner's session is not an SSH session, so adopt writes wan_to_local [icmp]: the admin's ssh from the
    # bastion would be dropped after the takeover (owner, 2026-12-19: deb-a reachable only after `nft flush ruleset`). Open ssh on the WAN, and in the hold.
    out = re.sub(r"(?m)^(  wan_to_local:\s*)\[icmp\][^\n]*$", r"\g<1>[icmp, ssh]", out)
    if re.search(r"(?m)^firewall:", out) and not re.search(r"(?m)^  hold_ssh:", out):
        out = re.sub(r"(?m)^firewall:\n", "firewall:\n  hold_ssh: all\n", out, count=1)
    if upstream and not re.search(r"(?m)^dns:", out):
        out = out.rstrip("\n") + "\ndns:\n  upstream:\n    mode: forward\n    servers: [" + ", ".join(upstream) + "]\n"
    return out


def build_of(want, madison):
    """`apt-cache madison dmzd` -> the newest testing build `WANT~tN` (highest N), or None."""
    best = None
    for ln in (madison or "").splitlines():
        parts = [s.strip() for s in ln.split("|")]
        if len(parts) >= 2 and parts[1].startswith(want + "~t") and parts[1][len(want) + 2:].isdigit():
            n = int(parts[1][len(want) + 2:])
            if best is None or n > best[0]:
                best = (n, parts[1])
    return best[1] if best else None


PATH_CHECKS = {"takeover", "address", "networkd", "reach", "confirm"}


def path_failures(failed):
    """The failed checks that concern the management path (the dead-man's business): 'stage1.post.address' yes, 'stage1.doctor' no."""
    return [f for f in failed if f.split(".")[-1] in PATH_CHECKS]


def deadman_script(facts, wan=WAN):
    """The external dead-man: the takeover's rollback, ifupdown again, then the recorded address and route if they are still missing."""
    a, g = facts["address"], facts.get("gateway") or ""
    route = f'ip route replace default via {g} dev {wan}\n' if g else ""
    return f"""#!/bin/sh
# deb-stage dead-man (tests/rig/deb_stage.py): the node back to ifupdown on its own
logger -t deb-stage "dead-man fired: restoring ifupdown on {wan}"
# unmasked first: a confirm masks them, and the rollback script's ifupdown restart needs them (run 1736: networkd stayed beside ifupdown)
systemctl unmask networking.service ifup@.service 2>/dev/null
systemctl enable networking.service 2>/dev/null
[ -f /usr/lib/dmz/takeover-rollback.sh ] && sh /usr/lib/dmz/takeover-rollback.sh
systemctl disable --now systemd-networkd.service systemd-networkd.socket 2>/dev/null
ip link set dev {wan} up
# the rollback script restarts ifup@{wan} itself (R-CLI-68); a second restart here would take the address and route down again (bed 2026-12-16)
if ! systemctl is-active -q ifup@{wan}.service; then
  ip addr flush dev {wan} scope global
  systemctl restart ifup@{wan}.service 2>/dev/null || ifup {wan}
  sleep 3
fi
ip -4 addr show {wan} | grep -q 'inet {a.split('/')[0]}/' || ip addr add {a} dev {wan}
{('ip -4 route show default | grep -q . || ' + route.strip()) if route else ''}
exit 0
"""


# ------------------------------------------------------------------ the node
def ip_json(*args):
    rc, out = sh(["ip", "-j", *args])
    try:
        return json.loads(out) if rc == 0 and out else []
    except ValueError:
        return []


def facts_now():
    return wan_facts(ip_json("-4", "addr", "show"), ip_json("-4", "route", "show", "default"))


def nameservers():
    try:
        txt = open("/etc/resolv.conf").read()
    except OSError:
        return []
    return [s for s in re.findall(r"(?m)^nameserver\s+(\d+\.\d+\.\d+\.\d+)", txt) if not s.startswith("127.")]


def unit_state(u):
    return sh(["systemctl", "is-active", u])[1].splitlines()[-1:] or [""]


def reachable(facts):
    ok_gw = facts and facts.get("gateway") and sh(["ping", "-c", "2", "-W", "2", facts["gateway"]])[0] == 0
    ok_forge = sh(["curl", "-fsS", "-m", "15", "-o", "/dev/null", "https://git.ashbyte.com/api/v1/version"])[0] == 0
    return bool(ok_gw), ok_forge


def arm_deadman(facts):
    os.makedirs(os.path.dirname(DEADMAN_SH), exist_ok=True)
    with open(DEADMAN_SH, "w") as f:
        f.write(deadman_script(facts))
    os.chmod(DEADMAN_SH, 0o755)
    sh(["systemctl", "stop", f"{DEADMAN}.timer", f"{DEADMAN}.service"])
    return sh(["systemd-run", f"--unit={DEADMAN}", "--on-active=20min", "/bin/sh", DEADMAN_SH])[0] == 0


def disarm_deadman():
    sh(["systemctl", "stop", f"{DEADMAN}.timer"])
    return unit_state(f"{DEADMAN}.timer")[0] != "active"


def recorded():
    try:
        return json.load(open(FACTS))
    except (OSError, ValueError):
        return None


def phase_probe(_a):
    os.makedirs(STATE, exist_ok=True)
    rc, osr = sh("sed -n 's/^PRETTY_NAME=//p' /etc/os-release")
    test("probe", "os", "Debian GNU/Linux 13" in osr, osr)
    f = facts_now()
    test("probe", "wan", f is not None and f.get("gateway") is not None, f"{WAN}: {f}")
    ifup = unit_state(f"ifup@{WAN}.service")[0]
    nd = unit_state("systemd-networkd.service")[0]
    test("probe", "ifupdown", ifup == "active" or nd == "active", f"ifup@{WAN} {ifup}, systemd-networkd {nd}")
    gw, forge = reachable(f)
    test("probe", "reach", gw and forge, f"gateway {gw}, forge {forge}")
    test("probe", "dns", bool(nameservers()), f"nameservers {nameservers()}")
    rc, v = sh(["dmzctl", "--version"])
    test("probe", "dmzd", None, v if rc == 0 else "dmzd not installed")
    if f and ifup == "active" and nd != "active":
        old = recorded() or {}
        json.dump({**f, "nameservers": nameservers() or old.get("nameservers", [])}, open(FACTS, "w"))


def phase_install(a):
    want = re.search(r'Version = "([^"]+)"', open(os.path.join(a.src, "internal/version/version.go")).read()).group(1)
    rc, out = sh(["bash", os.path.join(a.src, "tools/dmzd-setup-debian.sh"), "--testing", "--no-install"], timeout=900)
    test("install", "setup", rc == 0, out.splitlines()[-1] if out else "")
    sh("apt-get update -q", timeout=300)
    v = build_of(want, sh(["apt-cache", "madison", "dmzd"])[1])
    test("install", "build", v is not None, f"dmzd {v}" if v else f"the registry has no dmzd {want}~tN yet (testing.yml still running?)")
    if v is None:
        return
    # pinned: the tools of a newer testing run may be in the registry before its dmzd, and apt would not take the matching older tools by itself
    rc, out = sh(f"DEBIAN_FRONTEND=noninteractive apt-get install -y -q dmzd={v} dmzd-tools={v} dmzd-features={v}", timeout=900)
    test("install", "packages", rc == 0, out.splitlines()[-1] if out else "")
    rc, v = sh(["dmzctl", "--version"])
    test("install", "version", rc == 0 and v.split()[-1] == want, f"{v} (want {want}; the registry may lag the push by one testing run)")
    rc, aa = sh("aa-status 2>/dev/null | grep -A200 'complain mode' | grep -qx '   dmzd' && echo complain")
    test("install", "apparmor", "complain" in aa or None, "the dmzd profile is loaded in complain mode" if "complain" in aa else "AppArmor off or profile not listed")


def adopt(facts):
    rc, out = sh(["dmzctl", "host", "adopt", "--write", "--force"])
    if rc != 0:
        return False, out
    node = open("/etc/dmz/node.yml").read()
    link = wan_link(node)
    open("/etc/dmz/node.yml", "w").write(keep_names(node))
    zone = keep_zone(open("/etc/dmz/dmzd.yml").read(), upstream=facts.get("nameservers") or ())
    open("/etc/dmz/dmzd.yml", "w").write(zone.rstrip("\n") + "\n" + link)
    rc, out = sh(["dmzctl", "validate"])
    return rc == 0, out


def takeover(phase, facts):
    ok, out = adopt(facts)
    test(phase, "adopt", ok, out.splitlines()[-1] if out else "")
    if not ok:
        return False
    test(phase, "deadman", arm_deadman(facts), f"{DEADMAN}.timer armed, 20 min")
    rc, out = sh(["dmzctl", "host", "takeover", "--window", "15"], timeout=1200)
    print(out, flush=True)
    test(phase, "takeover", rc == 0, "dmzctl host takeover")
    f = facts_now()
    test(phase, "address", f is not None and f["address"] == facts["address"], f"{WAN}: {f}")
    nd = unit_state("systemd-networkd.service")[0]
    rc2, nl = sh(["networkctl", "list", "--no-pager", "--no-legend", WAN])
    test(phase, "networkd", nd == "active" and "configured" in nl, f"systemd-networkd {nd}: {nl}")
    gw, forge = reachable(f)
    test(phase, "reach", gw and forge, f"gateway {gw}, forge {forge}")
    return rc == 0


def phase_proof(_a):
    facts = recorded()
    if not facts:
        test("proof", "facts", False, "no probe facts: run the probe phase first, with ifupdown in charge")
        return
    took = takeover("proof", facts)
    rc, out = sh(["dmzctl", "host", "rollback"], timeout=300)
    print(out, flush=True)
    test("proof", "rollback", rc == 0, out.splitlines()[-1] if out else "")
    time.sleep(5)
    f = facts_now()
    test("proof", "back.address", f is not None and f["address"] == facts["address"] and f["gateway"] == facts["gateway"], f"{WAN}: {f}")
    ifup, nd = unit_state(f"ifup@{WAN}.service")[0], unit_state("systemd-networkd.service")[0]
    test("proof", "back.ifupdown", ifup == "active" and nd != "active", f"ifup@{WAN} {ifup}, systemd-networkd {nd}")
    gw, forge = reachable(f)
    test("proof", "back.reach", gw and forge, f"gateway {gw}, forge {forge}")
    test("proof", "disarm", disarm_deadman() if not FAILED else None, "dead-man disarmed" if not FAILED else "a check failed: the dead-man stays armed")
    test("proof", "took", took, "the takeover itself passed")


def phase_stage1(_a):
    facts = recorded()
    if not facts:
        test("stage1", "facts", False, "no probe facts")
        return
    if not takeover("stage1", facts):
        rc, out = sh(["dmzctl", "host", "rollback"], timeout=300)
        test("stage1", "rollback", rc == 0, "the takeover failed: rolled back")
        return
    rc, out = sh(["dmzctl", "host", "confirm"], timeout=300)
    print(out, flush=True)
    test("stage1", "confirm", rc == 0, out.splitlines()[-1] if out else "")
    phase_post(None, "stage1")
    # the dead-man guards the management path: only a failed reachability check keeps it armed (run 1736: a doctor finding left it armed, and it
    # fired over a confirmed box that was reachable)
    bad = path_failures(FAILED)
    test("stage1", "disarm", disarm_deadman() if not bad else None, "dead-man disarmed" if not bad else f"the management path failed ({' '.join(bad)}): the dead-man stays armed")


def phase_reset(_a):
    """A node back to ifupdown after a confirmed takeover (or a dead-man that left networkd beside ifupdown): rig use only."""
    facts = recorded()
    if not facts:
        test("reset", "facts", False, "no probe facts")
        return
    test("reset", "deadman", arm_deadman(facts), f"{DEADMAN}.timer armed, 20 min")
    rc, out = sh(["sh", DEADMAN_SH], timeout=600)       # the dead-man's own script, now
    print(out, flush=True)
    time.sleep(5)
    f = facts_now()
    test("reset", "address", f is not None and f["address"] == facts["address"] and f["gateway"] == facts["gateway"], f"{WAN}: {f}")
    ifup, nd = unit_state(f"ifup@{WAN}.service")[0], unit_state("systemd-networkd.service")[0]
    test("reset", "ifupdown", ifup == "active" and nd != "active", f"ifup@{WAN} {ifup}, systemd-networkd {nd}")
    gw, forge = reachable(f)
    test("reset", "reach", gw and forge, f"gateway {gw}, forge {forge}")
    test("reset", "dns", bool(nameservers()), f"nameservers {nameservers()}")
    if f and ifup == "active" and nd != "active" and nameservers():
        json.dump({**f, "nameservers": nameservers()}, open(FACTS, "w"))     # the facts of the node as ifupdown has it again
    bad = path_failures(FAILED)
    test("reset", "disarm", disarm_deadman() if not bad else None, "dead-man disarmed" if not bad else "the management path failed: the dead-man stays armed")


def phase_journal(a):
    """Read-only: the journal of the last hours about the takeover, the network and the runner, and the state now (rig-deb-a sends no journal to
    Loki, so the job log is where it is read)."""
    since = os.environ.get("DEB_SINCE", "-3h")
    units = ["forgejo-runner.service", "dmz-takeover-run.service", "dmz-takeover-rollback.service", "dmz-takeover-rollback.timer", "systemd-networkd.service",
             "networking.service", f"ifup@{WAN}.service", f"{DEADMAN}.service", "dmzd.service"]
    base = ["journalctl", "--no-pager", "-o", "short-iso-precise", "--since", since]
    # two reads: journalctl ANDs a -u match with a -t match (run 1753 got one line)
    rc, out = sh(base + [x for u in units for x in ("-u", u)], timeout=120)
    rc2, out2 = sh(base + ["-t", "dmzctl", "-t", "deb-stage", "-t", "kernel"], timeout=120)
    lines = sorted(set(out.splitlines() + out2.splitlines()))
    rc = rc or rc2
    print(f"--- journal since {since}: {len(lines)} lines (last 400)", flush=True)
    for ln in lines[-400:]:
        print(ln, flush=True)
    for c in (["dmzctl", "host", "status"], ["networkctl", "--no-pager"], ["ip", "-br", "addr"], ["ip", "route"], ["cat", "/etc/resolv.conf"],
              ["systemctl", "--no-pager", "list-timers", "--all", "dmz-*", "deb-*"], ["cat", "/var/lib/dmz/takeover-before/ifupdown.units"]):
        print(f"--- {' '.join(c)}", flush=True)
        print(sh(c, timeout=60)[1], flush=True)
    test("journal", "read", rc == 0, f"{len(lines)} journal lines")


def phase_post(_a, phase="post"):
    facts = recorded() or {}
    f = facts_now()
    test(phase, "post.address", f is not None and f["address"] == facts.get("address"), f"{WAN}: {f}")
    for u in ("systemd-networkd.service", "nftables.service", "dmzd.service", "kea-dhcp4-server.service", "dnsdist.service", "chrony.service"):
        s = unit_state(u)[0]
        res = sh(["systemctl", "show", "-P", "Result", u])[1].strip()
        ok = s == "active" or (u == "nftables.service" and res == "success")     # a oneshot: its last run counts
        test(phase, f"unit.{u.split('.')[0]}", ok, f"{u} {s} (result {res})")
    # chrony selects a real source only after a few polls; the doctor's AL-TIME-1 is right to call the orphan fallback a defect, so wait for it first
    synced = False
    for _ in range(36):
        f2 = sh(["chronyc", "-c", "tracking"])[1].split(",")
        if len(f2) > 1 and f2[1] not in ("", "127.127.1.1") and f2[0] not in ("7F7F0101", "4C4F434C"):
            synced = True
            break
        time.sleep(5)
    test(phase, "time.sync", synced, f"chrony tracking: {','.join(f2[:3]) if f2 else ''}")
    for u in ("networking.service", "ifup@.service"):
        rc, s = sh(["systemctl", "is-enabled", u])
        test(phase, f"masked.{u.split('.')[0].rstrip('@')}", s.strip() == "masked", f"{u} {s.strip()}")
    rc, out = sh(["dmzctl", "status"])
    test(phase, "status", rc == 0 and "kea-dhcp4-server.service" in out, "dmzctl status names Debian's units")
    rc, out = sh(["dmzctl", "doctor"], timeout=300)
    print(out[-3000:], flush=True)
    m = re.search(r"(\d+) defects?", out)
    # a warning (AL-BOOT-1 of the ifupdown boot) is not a failure; the declared WAN's MTU is set by the apply since 2.1.98 (Q-LINK-4 C, report-138)
    test(phase, "doctor", m is not None and m.group(1) == "0", m.group(0) if m else "no summary line")
    rc, out = sh("getent hosts deb.debian.org")
    test(phase, "dns", rc == 0, out.splitlines()[0] if out else "no answer")
    rc, n = sh("journalctl -k --no-pager -b | grep -c 'profile=\"dmzd\"'")
    test(phase, "apparmor.log", None, f"{n.strip()} log lines of the dmzd profile (complain mode, R-SEC-51)")
    print(sh("journalctl -k --no-pager -b | grep 'profile=\"dmzd\"' | tail -40")[1], flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("phase", choices=["probe", "install", "proof", "stage1", "post", "reset", "journal"])
    ap.add_argument("--src", default=os.getcwd())
    a = ap.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("deb_stage.py runs as root on the node")
    {"probe": phase_probe, "install": phase_install, "proof": phase_proof, "stage1": phase_stage1, "post": phase_post, "reset": phase_reset, "journal": phase_journal}[a.phase](a)
    print(f"deb_stage {a.phase}: {'FAILED ' + ' '.join(FAILED) if FAILED else 'ok'}", flush=True)
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
