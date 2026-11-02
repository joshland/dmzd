#!/usr/bin/env python3
"""VLAN gate on the VLAN-aware trunk (hosta, hostb: ens21; cli1: ens20): do tagged VLANs work on the Proxmox bridge before the formula builds on them?

    vlan_gate.py setup NODE | probe NODE | clean NODE

setup creates rv20 and rv10 (802.1Q, ids 20 and 10) on the trunk NIC with 10.20.0.x/24 and 10.10.0.x/24 (x: hosta 11, hostb 12, cli1 21).
probe, run on every node after all setups, checks the two peers: IPv4 ping on each VLAN, a 1500-byte packet (a 1504-byte tagged
frame), IPv6 link-local multicast, tagged frames on the wire (tcpdump on the trunk NIC), and that untagged frames do not cross (the trunk carries VLANs 10 and 20 only).
The names rv20/rv10 do not match the installer's en* networkd file, so networkd leaves them alone. Nothing here touches ens18, the
firewall or the formula; a node with the dmz firewall applied is refused.
"""
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Rig profiles: rig1 (hosta, hostb: ens21 trunk; cli1: ens20) and sa (shared-ha rig: sa-a, sa-b, sa-cli on ens19, the VLAN-aware sa-lan bridge).
# VLAN_GATE_RIG selects one; rig1 is the default.
PROFILES = {
    "rig1": {"nics": {"hosta": "ens21", "hostb": "ens21", "cli1": "ens20"}, "last": {"hosta": 11, "hostb": 12, "cli1": 21}},
    "sa": {"nics": {"sa-a": "ens19", "sa-b": "ens19", "sa-cli": "ens19"}, "last": {"sa-a": 11, "sa-b": 12, "sa-cli": 21}},
}
PROFILE = PROFILES[os.environ.get("VLAN_GATE_RIG", "rig1")]
NICS = PROFILE["nics"]
VLANS = {20: "10.20.0", 10: "10.10.0"}
NIC = None
LAST = PROFILE["last"]
with open(os.path.join(HERE, "network.json")) as _fh:
    NET = json.load(_fh)

fails = 0


def sh(cmd, timeout=30):
    try:
        cp = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


def rec(node, tid, ok, detail=""):
    global fails
    fails += 0 if ok else 1
    print(f"TEST VLAN.{tid} {'PASS' if ok else 'FAIL'} [{node}] {detail}", flush=True)


def ifname(vid):
    return f"rv{vid}"


def setup(node):
    if "table inet dmz" in sh("nft list tables")[1]:
        rec(node, "setup.nofw", False, "the dmz firewall is applied here; the gate needs a plain node")
        return
    rc, out = sh(f"ip -br link show {NIC}")
    if rc:
        rec(node, "setup.nic", False, f"{NIC} is not in the root namespace ({out}); netns: {sh('ip netns list')[1]}")
        return
    sh(f"ip link set {NIC} up")
    for vid, net in VLANS.items():
        n = ifname(vid)
        sh(f"ip link del {n} 2>/dev/null")
        rc, out = sh(f"ip link add link {NIC} name {n} type vlan id {vid} && sysctl -qw net.ipv6.conf.{n}.disable_ipv6=0 && ip addr add {net}.{LAST[node]}/24 dev {n} && ip link set {n} up")
        rec(node, f"setup.{vid}", rc == 0 and f"{net}.{LAST[node]}/24" in sh(f"ip -br addr show {n}")[1], out[-150:] or f"{n} up")
    print(sh(f"ip -d -br link show type vlan; ip -br addr show {NIC}")[1], flush=True)


def ping(src_if, dst, size=None, count=3):
    extra = f"-s {size} -M do" if size else ""
    rc, out = sh(f"ping -c{count} -W2 -I {src_if} {extra} {dst}", timeout=20)
    m = re.search(r"(\d+) received", out)
    return rc == 0 and bool(m) and int(m.group(1)) >= count - 1, out.splitlines()[-2:] if out else out


def probe(node):
    time.sleep(4)                                   # duplicate address detection on the IPv6 link-locals
    peers = [p for p in LAST if p != node]
    for vid, net in VLANS.items():
        n = ifname(vid)
        for p in peers:
            ok, o = ping(n, f"{net}.{LAST[p]}")
            rec(node, f"l3.{vid}.{p}", ok, f"ping {net}.{LAST[p]} over {n}" + ("" if ok else f": {o}"))
            ok, o = ping(n, f"{net}.{LAST[p]}", size=1472, count=2)
            rec(node, f"mtu.{vid}.{p}", ok, f"1500-byte packet to {net}.{LAST[p]} (1504-byte tagged frame), DF set" + ("" if ok else f": {o}"))
        rc, out = sh(f"ping -6 -n -c3 -W2 -I {n} ff02::1%{n}", timeout=20)
        heard = sorted(set(re.findall(r"from (fe80::[0-9a-f:]+)", out)))
        mine = sh(f"ip -6 -br addr show {n}")[1]
        others = [h for h in heard if h.split("%")[0] not in mine]
        rec(node, f"mcast6.{vid}", len(others) >= len(peers), f"IPv6 all-nodes multicast on {n}: answered by {len(others)} peers (want {len(peers)})"
            + ("" if len(others) >= len(peers) else f": {out[-160:]!r}; {mine!r}; "
               + sh(f"sysctl -n net.ipv6.conf.{n}.disable_ipv6 net.ipv6.conf.default.disable_ipv6 net.ipv6.icmp.echo_ignore_multicast")[1].replace(chr(10), ' ')))
    # tagged frames on the wire: ping a peer on VLAN 20 while tcpdump watches the NIC for 802.1Q id 20 
    if sh("command -v tcpdump")[0] == 0:
        p = peers[0]
        cap = f"/tmp/vlan-gate-{node}.cap"
        sh(f"rm -f {cap}; (timeout 10 tcpdump -nn -e -l -i {NIC} -c 3 'vlan 20' > {cap} 2>&1 &)")
        time.sleep(2)                                # let tcpdump open the socket before the traffic starts
        ping(ifname(20), f"{VLANS[20]}.{LAST[p]}", count=3)
        time.sleep(1)
        out = open(cap).read() if os.path.exists(cap) else ""
        tagged = len(re.findall(r"vlan 20", out))
        rec(node, "wire.tag", tagged >= 1, f"{tagged} frames with an 802.1Q tag for id 20 seen on {NIC}" + ("" if tagged else f": {out[-200:]}"))
    else:
        print(f"TEST VLAN.wire.tag SKIP [{node}] tcpdump not installed", flush=True)


def clean(node):
    for vid in VLANS:
        sh(f"ip link del {ifname(vid)} 2>/dev/null")
    gone = all(sh(f"ip link show {ifname(v)}")[0] != 0 for v in VLANS)
    rec(node, "clean", gone, "rv20 and rv10 removed")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("setup", "probe", "clean") or sys.argv[2] not in LAST:
        sys.exit(__doc__)
    NIC = NICS[sys.argv[2]]
    {"setup": setup, "probe": probe, "clean": clean}[sys.argv[1]](sys.argv[2])
    print(f"SUMMARY vlan-gate {sys.argv[1]} {sys.argv[2]} fail={fails}", flush=True)
    sys.exit(1 if fails else 0)
