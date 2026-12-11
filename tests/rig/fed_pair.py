#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The VIP-HA pair on rig-fedora (docs/dev/FEDORA-PLAN.md stage 3; R-SEC-49's HA gap): rig-fed-1a (primary) and rig-fed-1b (secondary) over ens20,
the LAN VIP on ens19 that rig-fed-cli sees, the WAN VIP on the common network. Run by `.forgejo/workflows/rig-fed-pair.yml`, one step per job; the
workflow's `needs:` are the barriers between the nodes (no coordinator). rig-fed-isp, on the common network, is the remote site of the feature
`ipsec` (stock strongSwan, firewalld opened for IPsec for the run). Stdlib only, on the node, as root.

Steps (`fed_pair.py <step>`, the node from FED_NODE):
    prep      fed-1a and fed-1b: safety (the owner's networkd takeover), the pre-dmzd baseline, build, install, the SELinux module, the pair's
              secrets and document, the dead-man (40 min), the daemon, an apply on a rollback window, confirmed
    pair      fed-1a and fed-1b at the same time: `dmzctl ha pair --yes` (Q-HA-28), then one more apply, confirmed
    check     fed-1a MASTER with both VIPs, fed-1b BACKUP with none; fed-cli: the LAN VIP answers from fed-1a's MAC
    tunnel    feature ipsec (else nothing): the MASTER holds the SA with fed-isp and the XFRM interface in its namespace, the BACKUP runs no
              charon; fed-cli: its test address and a route to the site through the LAN VIP; fed-isp: pings fed-cli from the site through the tunnel
    failover  fed-1a: maintenance on (fed-1b takes over), then off (fed-1a takes back); fed-1b: sees both; fed-cli: pings the LAN VIP throughout
              and reports the longest gap; fed-isp (feature ipsec): pings fed-cli through the tunnel throughout (the tunnel follows the VIP)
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

# feature ipsec: a site-to-site tunnel from the WAN VIP (local: vip, R-IPSEC-8) to rig-fed-isp, a stock strongSwan on the common network that only
# answers (start_action = trap); the pair initiates (R-IPSEC-26) and replaces a duplicate (R-IPSEC-27). The site network is a dummy on fed-isp.
ISP_ADDR = "10.77.9.173"        # rig-fed-isp on ens18 (docs/ci/RIG-NETWORK.md); prep-isp checks it
ISP_NIC = "ens18"
SITE_NET, SITE_ADDR, SITE_DEV = "10.200.93.0/24", "10.200.93.1", "fedsite"
LAN_NET = "192.168.93.0/24"
TUN = "fisp"
IPSEC_PSK_FILE = "/etc/dmz/ipsec/fisp.psk"
IPSEC_PSK = "fed-pair-ipsec-lab-key-0123456789abcdef"      # a lab key of an isolated rig, as the VRRP secret above
ISP_CONF = "/etc/strongswan/swanctl/conf.d/fedpair.conf"
ISP_STATE = "/var/lib/fed-stage/isp-state"                 # whether strongswan ran on fed-isp before the run (finish puts it back)


def features():
    """What the pair serves beside VRRP (the workflow's input `features`): a subset of ("dhcp", "ipsec")."""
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
    if "ipsec" in features():
        rules = [{"action": "permit", "to": "lan", "proto": "icmp"}]
        cfg["ipsec"] = {"tunnels": [{
            "name": TUN, "peer": ISP_ADDR, "local": "vip", "auth": {"psk_file": IPSEC_PSK_FILE},
            "local_networks": [LAN_NET], "peer_networks": [SITE_NET],
            "inbound": {"default": "deny", "rules": [{"action": "permit", "from": "lan", "proto": "icmp"}]},
            "outbound": {"default": "deny", "rules": rules},
            "initiate": True, "unique": "replace",
        }]}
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
    if NODE == "fed-isp":
        return isp_prep(t)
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
    if "ipsec" in features():
        write_secret(IPSEC_PSK_FILE, IPSEC_PSK)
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


def step_tunnel(a):
    """Feature ipsec (R-IPSEC-5, R-IPSEC-15, R-IPSEC-26) under dmzd_t: the MASTER's charon holds the SA with fed-isp, the XFRM interface is in the
    namespace dmz-vpn made, `dmzctl vpn status` reads charon; the BACKUP runs none. fed-cli and fed-isp make and use the path through it."""
    t = F.T("FP.TUN")
    if "ipsec" not in features():
        print("feature ipsec is off: no tunnel step", flush=True)
        return t.summary()
    if NODE == "fed-cli":
        cli_addr(True)
        F.sh(f"ip route replace {SITE_NET} via {LAN_VIP} dev {CLI_LAN}; ip route get {SITE_ADDR}")
        t.rec("route", f"via {LAN_VIP}" in F.sh(["ip", "route", "get", SITE_ADDR], show=False)[1], f"fed-cli reaches the site {SITE_NET} through the LAN VIP")
        return t.summary()
    if NODE == "fed-isp":
        return isp_tunnel(t)
    master = PAIR[NODE]["role"] == "primary"
    if master:
        ok = F.wait_for(lambda: "ESTABLISHED" in F.sh(["swanctl", "--list-sas"], show=False)[1], 90, 3)
        F.sh(["swanctl", "--list-sas"])
        t.rec("sa", ok, f"the MASTER's charon holds an IKE SA with fed-isp ({ISP_ADDR}) from the WAN VIP (R-IPSEC-8, R-IPSEC-26)")
        rc, out = F.sh(["ip", "-n", "ipsec", "-o", "link", "show", TUN])
        t.rec("xfrm", rc == 0, f"the XFRM interface {TUN} is in the namespace ipsec (R-IPSEC-6)")
        t.rec("strongswan", F.active("strongswan.service"), "strongswan.service runs on the MASTER")
        rc, out = F.sh(["dmzctl", "vpn", "status"])
        t.rec("status", rc == 0 and TUN in out and "not reachable" not in out, "dmzctl vpn status reads the tunnel from charon (report-120)")
        time.sleep(30)                          # fed-isp pings through the tunnel now: the AVC window covers the traffic
    else:
        t.rec("none", not F.active("strongswan.service"), "the BACKUP runs no charon (R-IPSEC-15)")
    return t.summary()


def isp_prep(t):
    """fed-isp, feature ipsec: stock strongSwan answering for the site 10.200.93.0/24 (a dummy), firewalld opened for IKE and ESP for the run."""
    if "ipsec" not in features():
        print("feature ipsec is off: fed-isp is not used", flush=True)
        return t.summary()
    have = F.sh(["ip", "-4", "-o", "addr", "show", "dev", ISP_NIC], show=False)[1]
    if not t.rec("addr", f" {ISP_ADDR}/" in have, f"fed-isp has {ISP_ADDR} on {ISP_NIC} (the pair's documents name it)"):
        return t.summary() or 1
    os.makedirs(os.path.dirname(ISP_STATE), exist_ok=True)
    if not os.path.exists(ISP_STATE):       # the state before the first run; a run that stopped early keeps the first one
        with open(ISP_STATE, "w") as fh:
            fh.write("active\n" if F.active("strongswan.service") else "inactive\n")
    if F.sh(["rpm", "-q", "strongswan"], show=False)[0] != 0:
        F.sh("dnf -y install strongswan", timeout=900)
    t.rec("pkg", F.sh(["rpm", "-q", "strongswan"], show=False)[0] == 0, "strongswan is installed on fed-isp")
    with open(ISP_CONF, "w") as fh:
        fh.write(isp_swanctl())
    os.chmod(ISP_CONF, 0o600)
    F.sh(f"ip link add {SITE_DEV} type dummy 2>/dev/null; ip addr replace {SITE_ADDR}/24 dev {SITE_DEV}; ip link set {SITE_DEV} up")
    F.sh("firewall-cmd --add-service=ipsec; firewall-cmd --list-services")
    F.sh("systemctl restart strongswan.service", timeout=60)
    rc, out = F.sh("swanctl --load-all --noprompt", timeout=60)
    t.rec("loaded", rc == 0 and "loaded connection 'fedpair'" in out, "fed-isp's charon loaded the site's connection (answering, trap)")
    return t.summary()


def isp_swanctl():
    """fed-isp's side: policy-based, answering (trap), the identities the pair expects by default (the two addresses, R-IPSEC-5)."""
    return f"""# fed_pair.py (feature ipsec): rig-fed-isp, the remote site of the Fedora pair's tunnel {TUN}. Removed by the finish step.
connections {{
    fedpair {{
        version = 2
        local_addrs = {ISP_ADDR}
        remote_addrs = {WAN_VIP}
        proposals = aes256gcm16-prfsha384-ecp384
        unique = replace
        local {{
            auth = psk
            id = {ISP_ADDR}
        }}
        remote {{
            auth = psk
            id = {WAN_VIP}
        }}
        children {{
            fedpair {{
                local_ts = {SITE_NET}
                remote_ts = {LAN_NET}
                esp_proposals = aes256gcm16
                start_action = trap
                dpd_action = trap
            }}
        }}
    }}
}}
secrets {{
    ike-fedpair {{
        id-1 = {ISP_ADDR}
        id-2 = {WAN_VIP}
        secret = "{IPSEC_PSK}"
    }}
}}
"""


def isp_ping(count, wait=60):
    """Ping fed-cli's test address from the site through the tunnel: (replies, sent)."""
    target = CLI_ADDR.split("/")[0]
    F.wait_for(lambda: F.sh(["ping", "-c", "1", "-W", "1", "-I", SITE_ADDR, target], show=False)[0] == 0, wait, 2)
    p = subprocess.run(["ping", "-n", "-c", str(count), "-i", "0.2", "-W", "1", "-I", SITE_ADDR, target], capture_output=True, text=True, timeout=count + 30)
    return probe_counts(p.stdout)


def isp_tunnel(t):
    ok = F.wait_for(lambda: "ESTABLISHED" in F.sh(["swanctl", "--list-sas"], show=False)[1], 120, 3)
    F.sh(["swanctl", "--list-sas"])
    t.rec("sa", ok, f"fed-isp holds an IKE SA with the pair's WAN VIP {WAN_VIP}, started by the pair (fed-isp only answers)")
    seqs, sent = isp_ping(25)
    t.rec("ping", sent > 0 and len(seqs) >= sent - 1, f"the site {SITE_ADDR} reaches fed-cli {CLI_ADDR.split('/')[0]} through the tunnel: {len(seqs)} of {sent} replies")
    n = F.sh(["swanctl", "--list-sas"], show=False)[1].count("ESTABLISHED")
    t.rec("one-sa", n == 1, f"{n} IKE SA(s) (want one: the pair initiates, fed-isp answers, R-IPSEC-26)")
    F.sh("ip -s xfrm state | head -30")
    return t.summary()


def isp_failover(t, seconds=110, interval=0.2):
    """The site pings fed-cli through the tunnel for the whole failover and takeback: the tunnel follows the WAN VIP (R-IPSEC-15)."""
    target = CLI_ADDR.split("/")[0]
    p = timed_ping(["ping", "-n", "-D", "-i", str(interval), "-c", str(int(seconds / interval)), "-W", "1", "-I", SITE_ADDR, target], seconds + 30)
    seqs, sent = probe_counts(p.stdout)
    gaps = probe_gaps(seqs, sent)
    worst = max(gaps, default=0) * interval
    print("ping's last lines: " + " | ".join(p.stdout.strip().splitlines()[-4:]), flush=True)
    print(f"site probe: rc {p.returncode}, {len(seqs)} replies of {sent}, gaps {gaps}; stderr {p.stderr.strip()[-200:]!r}", flush=True)
    F.sh(["swanctl", "--list-sas"])
    t.rec("tunnel.replies", sent > 0 and len(seqs) > sent * 0.5, f"fed-cli answered the site {len(seqs)} of {sent} probes through the tunnel across the failover and the takeback")
    t.rec("tunnel.outage", worst <= 60, f"longest outage through the tunnel {worst:.1f} s (placeholder limit 60 s; the new MASTER starts charon and initiates)")
    return t.summary()


def isp_finish(t):
    if "ipsec" not in features() and not os.path.exists(ISP_CONF):
        return t.summary()
    F.sh(f"rm -f {ISP_CONF}; swanctl --load-all --noprompt; swanctl --terminate --ike fedpair --timeout 5", timeout=60)
    before = open(ISP_STATE).read().strip() if os.path.exists(ISP_STATE) else "inactive"
    if before != "active":
        F.sh("systemctl stop strongswan.service", timeout=60)
    F.sh(f"ip link del {SITE_DEV} 2>/dev/null; firewall-cmd --remove-service=ipsec; true")
    if os.path.exists(ISP_STATE):
        os.remove(ISP_STATE)
    t.rec("restored", not os.path.exists(ISP_CONF) and F.active("strongswan.service") == (before == "active"),
          f"fed-isp is back as it was: no site connection, no {SITE_DEV}, strongswan {before}")
    return t.summary()


def xfrm_packets():
    """(rx, tx) packets of the XFRM interface in the namespace ipsec, or None."""
    rc, out = F.sh(["ip", "-n", "ipsec", "-s", "-j", "link", "show", TUN], show=False)
    try:
        st = __import__("json").loads(out)[0]["stats64"]
        return st["rx"]["packets"], st["tx"]["packets"]
    except (ValueError, LookupError, TypeError):
        return None


def tunnel_after_takeback(t):
    """run 1582: after the takeback fed-isp's new SA carried 157 packets out and 1 in for 79 s: the site's pings reached the pair and no reply
    went back through the tunnel. The SA must come back, and while fed-isp still pings, the XFRM interface must count packets both ways."""
    ok = F.wait_for(lambda: "ESTABLISHED" in F.sh(["swanctl", "--list-sas"], show=False)[1], 60, 2)
    t.rec("tunnel.sa", ok, "fed-1a's charon holds the SA with fed-isp again after the takeback (R-IPSEC-15)")
    a = xfrm_packets()
    time.sleep(10)
    b = xfrm_packets()
    both = a is not None and b is not None and b[0] > a[0] and b[1] > a[1]
    t.rec("tunnel.both-ways", both, f"the XFRM interface {TUN} counts the site's pings in and the replies out after the takeback: rx/tx {a} -> {b}")
    for cmd in (["swanctl", "--list-sas"], f"ip -n ipsec -s link show {TUN}", "ip -n ipsec route; ip -n ipsec -6 route; ip -n ipsec rule",
                "ip -n ipsec addr", "ip -s xfrm state | head -40", "ip xfrm policy | head -20", "ip -n ipsec neigh",
                "nft list counters 2>/dev/null | grep -B1 -A1 -E 'packets [1-9]' | head -60",
                "ip netns exec ipsec nft list counters 2>/dev/null | grep -B1 -A1 -E 'packets [1-9]' | head -40",
                "conntrack -L -p icmp 2>/dev/null | head -20; ip netns exec ipsec conntrack -L -p icmp 2>/dev/null | head -20",
                f"ip route get {SITE_ADDR}; ip route get {CLI_ADDR.split('/')[0]}"):
        F.sh(cmd)
    journal_since(240)


def journal_since(seconds):
    """report-127: the takeback's timeline on this node (run 1585: fed-1a's tunnel was back 30 to 37 s after it took the VIPs, fed-1b's in 1.4 s)."""
    F.sh(f"journalctl -o short-precise --no-pager --since '-{seconds}s' -u strongswan -u keepalived -u 'dmz-vpn@*' -t dmz-ha -t charon "
         f"-t charon-systemd -t Keepalived_vrrp -t keepalived -t dmzd -u dmzd | grep -v -E 'TLS|api: ' | tail -150", timeout=60)


def step_failover(a):
    t = F.T("FP.FO")
    if NODE == "fed-isp":
        return isp_failover(t) if "ipsec" in features() else t.summary()
    if NODE == "fed-cli":
        cli_addr(True)
        try:
            return cli_probe(t)
        finally:
            if "ipsec" in features():
                # report-127: the site (fed-isp) pings this address through the tunnel and its probe ends later than this one: taking the
                # address away first looked like a tunnel that stopped answering 30 s after the takeback (runs 1582, 1585, 1588)
                time.sleep(45)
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
        if "ipsec" in features():
            tunnel_after_takeback(t)
        return t.summary()
    st = wait_state("MASTER", 90)                          # fed-1b
    t.rec("takeover", st == "MASTER", f"fed-1b took over while fed-1a is in maintenance: {st}")
    t.rec("takeover.vips", has_addr(F.WAN, WAN_VIP) and has_addr(F.LAN, LAN_VIP), "fed-1b holds both VIPs")
    st = wait_state("BACKUP", 120)
    t.rec("release", st == "BACKUP", f"fed-1b is the standby again after fed-1a came back: {st}")
    time.sleep(2)
    ha_log(t)
    if "ipsec" in features():
        time.sleep(3)
        journal_since(200)
    return t.summary()


def ha_log(t):
    """R-HA-56 (Q-HA-53): keepalived and its scripts log to /run/dmz/keepalived.log, and dmzd copies the lines into the journal, where an admin
    finds them with -u keepalived (OBJECT_SYSTEMD_UNIT from a root sender) and -t dmz-ha, marked DMZ_FORWARDED=1. fed-1b took over and gave
    the VIPs back in this step: each of its transitions is in the file and in the journal."""
    rc, f = F.sh("grep -c -E 'Entering (MASTER|BACKUP) STATE' /run/dmz/keepalived.log; grep -c '^dmz-ha: VRRP state' /run/dmz/keepalived.log",
                 show=False)
    n = [int(x) for x in f.split()[:2]] + [0, 0]
    t.rec("log.file", n[0] >= 2 and n[1] >= 2, f"/run/dmz/keepalived.log has {n[0]} keepalived transitions and {n[1]} notify state lines")
    rc, u = F.sh("journalctl -u keepalived --since -400s -o cat --no-pager | grep -c -E 'Entering (MASTER|BACKUP) STATE'", show=False)
    t.rec("log.unit", rc == 0 and int(u.strip() or 0) >= 2, f"journalctl -u keepalived shows {u.strip() or 0} transitions")
    rc, d = F.sh("journalctl -t dmz-ha --since -400s -o cat --no-pager | grep -c 'VRRP state'", show=False)
    t.rec("log.tag", rc == 0 and int(d.strip() or 0) >= 2, f"journalctl -t dmz-ha shows {d.strip() or 0} notify state lines")
    rc, m = F.sh("journalctl DMZ_FORWARDED=1 --since -400s -o cat --no-pager | wc -l", show=False)
    t.rec("log.mark", int(m.strip() or 0) >= 4, f"{m.strip() or 0} journal entries carry DMZ_FORWARDED=1")
    F.sh("journalctl -u keepalived -t keepalived -t dmz-ha --since -400s -o short-precise --no-pager | tail -25; "
         "journalctl -u keepalived --since -400s -o short-precise --no-pager | tail -8")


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
    # -c and no -w: with a deadline iputils ping exits at its first ICMP error (run 1552: "+1 errors" at the takeback, 50 s into 110); the
    # subprocess timeout is the bound
    p = timed_ping(["ping", "-n", "-D", "-i", str(interval), "-c", str(int(seconds / interval)), "-W", "1", "-I", CLI_LAN, LAN_VIP], seconds + 30)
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


class Probe:
    """What a timed ping printed: stdout, stderr, returncode (None when it had to be interrupted)."""
    def __init__(self, stdout, stderr, returncode):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def timed_ping(argv, seconds):
    """Run ping for at most <seconds>, then interrupt it (SIGINT: it prints its summary) and keep what it printed. iputils ping slows down
    while replies are missing, so a count that crosses a long outage outlasts any fixed bound (run 1579: both probes killed at 140 s with all
    their output lost); a deadline (-w) is no answer either, ping exits at its first ICMP error (run 1552)."""
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = p.communicate(timeout=seconds)
        return Probe(out, err, p.returncode)
    except subprocess.TimeoutExpired:
        p.send_signal(2)
        try:
            out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        return Probe(out, (err or "") + f" (interrupted after {seconds} s)", None)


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
    if NODE == "fed-isp":
        return isp_finish(t)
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


STEPS = {"prep": step_prep, "pair": step_pair, "check": step_check, "tunnel": step_tunnel, "failover": step_failover, "finish": step_finish}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=sorted(STEPS))
    ap.add_argument("--src", default=os.path.dirname(os.path.dirname(HERE)))
    a = ap.parse_args(argv)
    a.wan_prefix = ""
    if os.geteuid() != 0:
        print("fed_pair: root only", file=sys.stderr)
        return 2
    if NODE in ("fed-cli", "fed-isp"):                      # the client and the remote site have no dmzd and no module: their steps only probe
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
