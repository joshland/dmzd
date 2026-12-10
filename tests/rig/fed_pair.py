#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The VIP-HA pair on rig-fedora (docs/dev/FEDORA-PLAN.md stage 3; R-SEC-49's HA gap): rig-fed-1a (primary) and rig-fed-1b (secondary) over ens20,
the LAN VIP on ens19 that rig-fed-cli sees, the WAN VIP on the common network. Run by `.forgejo/workflows/rig-fed-pair.yml`, one step per job; the
workflow's `needs:` are the barriers between the nodes (no coordinator: rig-fed-isp runs firewalld and is not needed). Stdlib only, on the node, as root.

Steps (`fed_pair.py <step>`, the node from FED_NODE):
    prep      fed-1a and fed-1b: safety (the owner's networkd takeover), the pre-dmzd baseline, build, install, the SELinux module, the pair's
              secrets and document, the dead-man (40 min), the daemon, an apply on a rollback window, confirmed
    pair      fed-1a and fed-1b at the same time: `dmzctl ha pair --yes` (Q-HA-28), then one more apply, confirmed
    check     fed-1a MASTER with both VIPs, fed-1b BACKUP with none; fed-cli: the LAN VIP answers from fed-1a's MAC
    failover  fed-1a: maintenance on (fed-1b takes over), then off (fed-1a takes back); fed-1b: sees both; fed-cli: pings the LAN VIP throughout
              and reports the longest gap
    finish    fed-1a and fed-1b: the dead-man script restores the pre-dmzd baseline now, the dead-man is disarmed
Every step on a firewall ends with the SELinux report of fed_stage (AVC lines of dmzd and what it drives, judged when enforcing).
"""
import argparse
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fed_stage as F  # noqa: E402  (FED_NODE is read there too)

NODE = F.NODE
PAIR = {   # rig-fedora: ens18 the common network (WAN side), ens19 isonet3 (LAN, with fed-cli), ens20 isomesh (the HA link): docs/ci/RIG-NETWORK.md
    "fed-1a": {"role": "primary", "lan": "192.168.93.2/24", "ha": "10.254.93.1/30", "peer": "10.254.93.2"},
    "fed-1b": {"role": "secondary", "lan": "192.168.93.3/24", "ha": "10.254.93.2/30", "peer": "10.254.93.1"},
}
LAN_VIP = "192.168.93.1"        # the address the stage runs gave fed-1a alone: the client's view of "the firewall" does not change
WAN_VIP = "10.77.9.174"         # free on the common network: rig-sa has .160-.170, rig-fedora's nodes .171-.173 and .180 (checked with arping -D in prep)
VRID = 93                       # rig-sa's pair runs VRRP on the same segment: an id of its own
HA_NIC = "ens20"
CLI_LAN = "ens19"
LEASE_CON = "fedpair-lease"     # the NetworkManager profile of fed-cli's DHCP lease (cli_lease); made and deleted by the check step
CLI_ADDR = "192.168.93.50/24"   # fed-cli's test address on the pair's LAN (cli_addr)
VRRP_SECRET = "fedha-93"        # VRRP PASS is limited to 8 characters
SYNC_KEY = "fed-ha-sync-key-0123456789abcdef0123456789abcdef"
VRRP_FILE, SYNC_FILE = "/etc/dmz/ha/vrrp.secret", "/etc/dmz/ha/sync.key"
DEADMAN_MIN = 40


def features():
    """What the pair serves beside VRRP (the workflow's input `features`): () or ("dhcp",)."""
    return tuple(f for f in os.environ.get("FED_PAIR_FEATURES", "").replace(" ", "").split(",") if f)


def pair_config(facts, node=NODE):
    """The pair document of one node: the stage 1 document of fed_stage with the node's own LAN address and an `ha:` section (schema 2, VIP-HA)."""
    me = PAIR[node]
    cfg = F.build_config(facts, features=features(), lan_cidr=me["lan"])
    cfg["hostname"] = f"rig-{node}"
    cfg["ha"] = {
        "enabled": True,
        "role": me["role"],
        "interface": {"match": {"mac": F.nic_mac(HA_NIC)}, "name": HA_NIC, "address": me["ha"]},
        "peer": me["peer"],
        "vip": {"wan": f"{WAN_VIP}/{facts['address'].split('/')[1]}", "lan": f"{LAN_VIP}/24"},
        "vrid": VRID,
        "auth_pass_file": VRRP_FILE,
        "sync_key_file": SYNC_FILE,      # Q-HA-27: the guard's key, the same on both nodes
        "preempt": True,
    }
    return cfg


def write_secret(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)     # R-SEC-41
    with open(path, "w") as fh:
        fh.write(text + "\n")
    os.chmod(path, 0o600)


def ha_state():
    """MASTER, BACKUP, FAULT or None, from `dmzctl ha status` (as the rig suites read it)."""
    rc, out = F.sh(["dmzctl", "ha", "status"], show=False)
    m = re.search(r"^state\s+(\w+)", out, re.M)
    return m.group(1) if m else None


def wait_state(want, seconds):
    end, st = time.time() + seconds, None
    while time.time() < end:
        st = ha_state()
        if st == want:
            return st
        time.sleep(2)
    return st


def has_addr(nic, addr):
    return f" {addr}/" in F.sh(["ip", "-4", "-o", "addr", "show", "dev", nic], show=False)[1]


def step_prep(a):
    t = F.T("FP.PREP")
    if NODE not in PAIR:
        return t.rec("node", False, f"{NODE} is not a firewall of the pair") or 1
    f = F.safety(t)
    F.sh(["rm", "-f", ROLERATE])
    if not f or not F.clean_slate(t):
        return t.summary() or 1
    rc, out = F.sh(["arping", "-D", "-q", "-c", "2", "-I", F.WAN, WAN_VIP], show=False)
    if not t.rec("vip.free", rc == 0 or has_addr(F.WAN, WAN_VIP), f"the WAN VIP {WAN_VIP} answers no ARP on the common network (arping -D rc {rc})"):
        return t.summary() or 1
    F.backup_state()
    bindir, ver = F.build(a.src)
    if not t.rec("build", bool(bindir), f"dmzd and dmzctl built from the checked-out commit: {ver}"):
        return t.summary() or 1
    F.install(a.src, bindir)
    if not F.selinux_module(t, a.src):
        return t.summary() or 1
    write_secret(VRRP_FILE, VRRP_SECRET)
    write_secret(SYNC_FILE, SYNC_KEY)
    F.write_config(pair_config(f))
    F.sh("dmzctl journal on")
    rc, out = F.sh(["dmzctl", "validate"])
    if not t.rec("validate", rc == 0, f"dmzctl validate accepts the pair document of {NODE}"):
        return t.summary() or 1
    if not F.start_daemon(t):
        return t.summary() or 1
    F.selinux_domain(t)
    F.arm(DEADMAN_MIN)
    t.rec("armed", F.armed(), f"dead-man armed for {DEADMAN_MIN} min (the finish step or the dead-man restores the baseline)")
    rc, out = F.apply_via_daemon(t, "apply", 10)
    if rc != 0:
        return F.finish_failed(t, "the pair apply failed or was refused: dmzd rolls it back and the dead-man stays armed")
    F.net_intact(t, "net.after")
    F.ssh_still_open(t, "ssh.after")
    rc, out = F.sh(["dmzctl", "confirm"])
    t.rec("confirm", rc == 0, "dmzctl confirm keeps the apply")
    t.rec("keepalived", F.active("keepalived.service"), "keepalived runs (it was started by the apply)")
    return t.summary()


def step_pair(a):
    """Q-HA-28 (option Z), as an operator does it and as tests/rig/suitelib.pair_now does: the guard stopped (the pair socket is the heartbeat's), both
    nodes run `dmzctl ha pair --yes` at about the same time (the jobs start together after both prep jobs), the guard back, one more apply."""
    t = F.T("FP.PAIR")
    F.sh("systemctl stop dmz-ha-guard.service")
    rc, out = F.sh(["dmzctl", "ha", "pair", "--yes", "--timeout", "180"], timeout=240)
    F.sh("systemctl start dmz-ha-guard.service")
    if not t.rec("pinned", rc == 0, f"dmzctl ha pair on {NODE} (rc {rc}): {out.strip().splitlines()[-1] if out.strip() else ''}"):
        return t.summary() or 1
    rc, out = F.apply_via_daemon(t, "apply", 10)
    if rc == 0:
        F.net_intact(t, "net.after")
        rc, _ = F.sh(["dmzctl", "confirm"])
        t.rec("confirm", rc == 0, "dmzctl confirm keeps the paired apply")
    return t.summary()


def step_check(a):
    t = F.T("FP.CHECK")
    if NODE == "fed-cli":
        if "dhcp" in features():
            cli_lease(t)        # first: removing the lease's connection flushes ens19 (run 1544 lost the test address that way)
        cli_addr(True)
        ok = F.wait_for(lambda: F.sh(["ping", "-c", "1", "-W", "1", "-I", CLI_LAN, LAN_VIP], show=False)[0] == 0, 60, 2)
        t.rec("vip.ping", ok, f"the LAN VIP {LAN_VIP} answers on {CLI_LAN}")
        print(f"neighbour of the VIP: {F.sh(['ip', 'neigh', 'show', LAN_VIP, 'dev', CLI_LAN], show=False)[1].strip()}", flush=True)
        if not ok:      # run 1526: the MAC resolved and no echo came back; the source the ping used and the client's lease
            F.sh(f"ip -br addr show {CLI_LAN}; ip -4 route; ip route get {LAN_VIP}; nmcli -t -f DEVICE,STATE,CONNECTION dev 2>/dev/null")
        return t.summary()
    want = "MASTER" if PAIR[NODE]["role"] == "primary" else "BACKUP"
    st = wait_state(want, 90)
    t.rec("state", st == want, f"{NODE} is {st} (want {want}: the primary preempts)")
    holds = has_addr(F.WAN, WAN_VIP) and has_addr(F.LAN, LAN_VIP)
    none = not has_addr(F.WAN, WAN_VIP) and not has_addr(F.LAN, LAN_VIP)
    t.rec("vips", holds if want == "MASTER" else none, f"{NODE} {'holds both VIPs' if want == 'MASTER' else 'holds no VIP'} (wan {WAN_VIP}, lan {LAN_VIP})")
    for u in ("keepalived", "conntrackd", "dmz-ha-guard"):
        t.rec(f"unit.{u}", F.active(f"{u}.service"), f"{u}.service is active")
    if "dhcp" in features():    # kea's state (its HA hook waits for the partner before it serves: run 1543 gave fed-cli no lease)
        F.sh("systemctl is-active kea-dhcp4; journalctl -u kea-dhcp4 -n 40 --no-pager -o cat | cut -c1-220; ss -ltnp | grep -i kea")
    if want == "MASTER":        # what reaches the LAN VIP while fed-cli pings it (check-cli runs beside this job; run 1526: no echo reply)
        F.sh(f"ip -br link show {F.LAN}; timeout 25 tcpdump -nn -e -i {F.LAN} -c 12 'icmp or arp' 2>&1 | tail -14", timeout=60)
    rc, out = F.sh(["dmzctl", "ha", "status"])
    t.rec("peer", "reachable on" in out and "NOT reachable" not in out, f"the peer answers on {HA_NIC}")
    rc, out = F.sh(["dmzctl", "doctor", "--no-probe", "--json"])        # run 1526: the plain text is no JSON
    defects, _ = F.doctor_defects(out)
    t.rec("doctor", not defects, f"dmzctl doctor: no defect (exit {rc}; defects: {defects})")
    return t.summary()


def step_failover(a):
    t = F.T("FP.FO")
    if NODE == "fed-cli":
        cli_addr(True)
        try:
            return cli_probe(t)
        finally:
            cli_addr(False)
    if NODE == "fed-1a":
        time.sleep(15)                                    # the client's probe runs first
        rc, out = F.sh(["dmzctl", "ha", "maintenance", "on"])
        t.rec("maint.on", rc == 0, "dmzctl ha maintenance on: fed-1a steps down")
        st = wait_state("BACKUP", 60)
        t.rec("down", st == "BACKUP", f"fed-1a is {st} in maintenance (want BACKUP)")
        t.rec("down.vips", not has_addr(F.WAN, WAN_VIP) and not has_addr(F.LAN, LAN_VIP), "fed-1a holds no VIP in maintenance")
        time.sleep(30)
        rc, out = F.sh(["dmzctl", "ha", "maintenance", "off"])
        t.rec("maint.off", rc == 0, "dmzctl ha maintenance off")
        st = wait_state("MASTER", 90)
        t.rec("back", st == "MASTER", f"fed-1a took the VIPs back: {st} (preempt)")
        t.rec("back.vips", has_addr(F.WAN, WAN_VIP) and has_addr(F.LAN, LAN_VIP), "fed-1a holds both VIPs again")
        return t.summary()
    st = wait_state("MASTER", 90)                          # fed-1b
    t.rec("takeover", st == "MASTER", f"fed-1b took over while fed-1a is in maintenance: {st}")
    t.rec("takeover.vips", has_addr(F.WAN, WAN_VIP) and has_addr(F.LAN, LAN_VIP), "fed-1b holds both VIPs")
    st = wait_state("BACKUP", 120)
    t.rec("release", st == "BACKUP", f"fed-1b is the standby again after fed-1a came back: {st}")
    return t.summary()


def cli_lease(t):
    """The pair's DHCP (kea on the MASTER): NetworkManager on fed-cli asks for a lease on ens19 for a moment, then its connection is removed again
    (fed-cli keeps no lease of the pair's between runs)."""
    # an explicit profile: `nmcli device connect` used NetworkManager's own "Wired connection 2" in run 1544 (a lease) and made a profile "ens19"
    # in runs 1543 and 1549 that never asked kea (no packet of fed-cli's in kea's log)
    F.sh(f"nmcli device set {CLI_LAN} managed yes; nmcli connection delete {LEASE_CON} 2>/dev/null; "
         f"nmcli connection add type ethernet ifname {CLI_LAN} con-name {LEASE_CON} autoconnect no ipv4.method auto ipv6.method disabled && "
         f"nmcli connection up {LEASE_CON}", timeout=90)
    got = F.wait_for(lambda: bool(lease_addr()), 90, 3)      # kea's HA hook may still be syncing with its partner
    t.rec("dhcp.lease", got, f"fed-cli took a lease on {CLI_LAN} from the pair: {lease_addr() or 'none'}")
    if not got:     # run 1543: activated, no address; what the client asked and heard
        F.sh(f"ip -br addr show {CLI_LAN}; nmcli -f IP4,DHCP4 device show {CLI_LAN}; journalctl -u NetworkManager --since -2min --no-pager | grep -i dhcp | tail -15")
    F.sh(f"nmcli connection delete {LEASE_CON}")


def lease_addr():
    """fed-cli's address on the pair's LAN other than the test address: the lease."""
    rc, out = F.sh(f"ip -4 -o addr show {CLI_LAN}", show=False)
    return next((a for a in re.findall(r"inet (192\.168\.93\.\d+)/", out) if a != CLI_ADDR.split("/")[0]), "")


def cli_addr(on):
    """fed-cli's address on the pair's LAN. The pair serves no DHCP yet, and fed-cli's ens19 has no address of its own (run 1529: NetworkManager had
    it disconnected, so the probes left from the WAN address: a WAN source on the LAN gets no reply). An isolated test LAN: a left-over address
    (a run that stops before the failover step) harms nothing and the next run replaces it."""
    # NetworkManager owns ens19: its activation attempts flush an address it did not set (runs 1530 to 1544: ping ended after 16 to 59 s, the
    # address gone). Unmanaged while the test address is there, managed again after.
    if on:
        # NetworkManager takes the device down after `managed no`, a moment later (run 1549: ping ended after 3 probes): settle, then add
        F.sh(f"nmcli device set {CLI_LAN} managed no; sleep 3; ip link set {CLI_LAN} up; ip addr replace {CLI_ADDR} dev {CLI_LAN}")
        time.sleep(3)
        F.sh(f"ip -br addr show {CLI_LAN}; nmcli -t -f DEVICE,STATE dev | grep {CLI_LAN}")
    else:
        F.sh(f"ip addr del {CLI_ADDR} dev {CLI_LAN} 2>/dev/null; nmcli device set {CLI_LAN} managed yes; true")


def cli_probe(t, seconds=110, interval=0.2):
    """Ping the LAN VIP every 0.2 s for the whole failover and takeback; the longest run of lost replies is the outage the client saw."""
    # -c as well as -w: with -w alone ping ended after 41 to 59 s of its 110 in every run (1530 to 1543), before the takeback in run 1543
    p = subprocess.run(["ping", "-n", "-D", "-i", str(interval), "-c", str(int(seconds / interval)), "-W", "1", "-w", str(seconds + 10),
                        "-I", CLI_LAN, LAN_VIP],
                       capture_output=True, text=True, timeout=seconds + 30)
    seqs, sent = probe_counts(p.stdout)
    gaps = probe_gaps(seqs, sent)
    worst = max(gaps, default=0) * interval
    print("ping's last lines: " + " | ".join(p.stdout.strip().splitlines()[-4:]), flush=True)
    print(f"probe: rc {p.returncode}, {len(seqs)} replies of {sent} sent, gaps (in probes, the leading and trailing ones included) {gaps}; "
          f"stderr {p.stderr.strip()[-200:]!r}", flush=True)
    # run 1530: ping ended after 57 s of its 110 (both events inside, every probe answered); judged on what it sent, the early end is reported
    t.rec("replies", sent > 0 and len(seqs) > sent * 0.5, f"the LAN VIP answered {len(seqs)} of {sent} probes across the failover and the takeback")
    t.rec("outage", worst <= 10, f"longest outage {worst:.1f} s (placeholder limit 10 s; the rig pairs measure the real one with irtt)")
    return t.summary()


def probe_counts(text):
    """ping -D output -> (sorted icmp_seq of the replies, packets transmitted). Without the summary line the highest reply is the count."""
    seqs = sorted({int(m) for m in re.findall(r"icmp_seq=(\d+)", text)})
    m = re.search(r"(\d+) packets transmitted", text)
    return seqs, int(m.group(1)) if m else (seqs[-1] if seqs else 0)


def probe_gaps(seqs, sent):
    """Runs of unanswered probes, in probes: between replies, before the first and after the last (a trailing outage is an outage too)."""
    if not seqs:
        return [sent] if sent else []
    gaps = [b - a - 1 for a, b in zip(seqs, seqs[1:]) if b - a > 1]
    head, tail = seqs[0] - 1, sent - seqs[-1]
    return [g for g in [head] + gaps + [tail] if g > 0]


# the guard's role-change counter (R-HA-30) survives a restart by design, and the dead-man leaves /var/lib/dmz: the role changes of one run counted
# in the next (run 1539: AL-HA-30 on fed-1b at the check, after ten runs in two hours). The pair's runs start and end without it.
ROLERATE = "/var/lib/dmz/ha-rolerate.json"


def step_finish(a):
    t = F.T("FP.FIN")
    F.sh(["dmzctl", "ha", "maintenance", "off"], show=False)
    F.sh([F.DEADMAN_SH], timeout=180)
    F.sh(["rm", "-f", ROLERATE])
    time.sleep(5)
    F.disarm()
    left = F.leftovers()
    t.rec("baseline", not left, f"{NODE} is back at its pre-dmzd baseline{': still ' + ', '.join(left) if left else ''}")
    t.rec("vips.gone", not has_addr(F.WAN, WAN_VIP) and not has_addr(F.LAN, LAN_VIP), "no VIP is left on the node")
    F.net_intact(t, "net")
    return t.summary()


STEPS = {"prep": step_prep, "pair": step_pair, "check": step_check, "failover": step_failover, "finish": step_finish}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=sorted(STEPS))
    ap.add_argument("--src", default=os.path.dirname(os.path.dirname(HERE)))
    a = ap.parse_args(argv)
    a.wan_prefix = ""
    if os.geteuid() != 0:
        print("fed_pair: root only", file=sys.stderr)
        return 2
    if NODE == "fed-cli":                                   # the client has no dmzd and no module: its steps only probe
        return STEPS[a.step](a)
    since = time.time() - 2
    if a.step != "prep":                                    # prep loads the module first, then enforces (selinux_module)
        F.enforce_if_ready(a.src)
    try:
        rc = STEPS[a.step](a)
        return max(rc or 0, F.selinux_report(f"pair-{a.step}", since))
    finally:
        if F.SELINUX_MODE0 and F.SELINUX_MODE0[0] == "Permissive":
            F.sh("setenforce 0")
            print("SELinux: back to Permissive (the node's own mode)", flush=True)


if __name__ == "__main__":
    sys.exit(main())
