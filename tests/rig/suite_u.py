#!/usr/bin/env python3
"""Phase U: VLAN on the single-node lane (DMZ_RIG_PROFILE=single, workflow rig-single-suite.yml, `phases: U`), ids `U.<id>`.

Owner, 2026-11-13: "hostc/cli2 - ens19 should be able to carry tagged traffic"; "yes" to a VLAN test on hostc/cli2; "clic is the coordinator for hostc".
It is phase V (suite_v.py, hosta + cli1 on the trunk NIC ens21) on rig-2's own wiring: the trunk NIC is `ens19` on both nodes (isonet2, which carries tagged frames).

    hostc   the DUT: its LAN is VLAN 20 on ens19, declared in `links:` (docs/spec/network.md); rigcfg.vlan("hostc"); the WAN (ens18) is untouched
    cli2    the LAN client, tagged on VLAN 20 in netns `lan` (the same fixture as phase V: ens19 moves into the namespace)
    clic    the coordinator and the WAN-side simulator: the "internet" that hostc's NAT reaches over the control network (http on 8081)

    U1  the VLAN device exists with id 20 on ens19, carries 10.20.0.1/24, and networkd has configured it
    U2  ens19 carries no address (the VLAN does): the isonet2 address 192.168.88.1 is gone
    U3  the firewall rules and Kea name the VLAN device
    C2  a second apply changes nothing
    U10 the tagged client gets its reservation, the router, DNS and the domain from Kea over the VLAN (R-NET: the VLAN is the LAN)
    U11 ping the firewall, a 1500-byte packet (1504-byte tagged frame), ping and http to clic through the NAT, DNS through the VLAN
    U12 DHCP without the tag on ens19, and DHCP on another VLAN id (10), get no answer
    U13 the VLAN device counted the traffic

A one-NIC trunk is what phase V's first scenario uses too; the bridge, zones, IPv6, 6in4 and HE scenarios of phase V stay on rig-1 (they need no more of the lane).
"""
import json
import os
import re
import signal
import time

import dhcpc
import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hostc": "cli2", "cli2": "hostc", "clic": "hostc"}
VID = 20
WRONG_VID = 10
NIC = "ens19"                       # the trunk NIC of hostc and of cli2 (rigcfg.VLAN_NIC)
DEV = f"v{VID}"
LAN = f"10.{VID}.0.1"
RES = f"10.{VID}.0.50"
DOMAIN = f"vlan{VID}.test"
NS = L.NETNS
WEB = L.COORD_HOST                  # clic, the role cliw


def d_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", NIC)}
    cfg = ctx.data["base"] = rigcfg.vlan(ctx.node, macs, VID)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s")


def d_state(ctx):
    t = ctx.t
    rc, out = L.sh(f"ip -d -j link show {DEV}")
    try:
        j = json.loads(out)[0]
        info = j.get("linkinfo", {})
        vid = info.get("info_data", {}).get("id")
        ok = info.get("info_kind") == "vlan" and vid == VID and j.get("link") == NIC and j.get("operstate") in ("UP", "UNKNOWN")
        t.rec("U1.dev", "PASS" if ok else "FAIL", f"{DEV}: kind={info.get('info_kind')} id={vid} parent={j.get('link')} (want {NIC}) state={j.get('operstate')}")
    except (ValueError, IndexError):
        t.rec("U1.dev", "FAIL", f"no {DEV}: {out[-200:]}")
    rc, out = L.sh(f"ip -4 -o addr show dev {DEV}")
    t.rec("U1.addr", "PASS" if f"{LAN}/24" in out else "FAIL", f"{DEV} carries {LAN}/24: {out.strip()[-80:]}")
    rc, out = L.sh(f"networkctl status {DEV} --no-pager | head -12")
    t.rec("U1.networkd", "PASS" if re.search(r"State:.*(routable|configured|degraded|carrier)", out) or "configured" in out.lower() else "FAIL", out.replace("\n", " | ")[:200])
    rc, out = L.sh(f"ip -4 -o addr show dev {NIC}")
    t.rec("U2", "PASS" if "192.168.88." not in out else "FAIL", f"{NIC} has no isonet2 address left: {out.strip() or 'no IPv4'}")
    rules = L.sh("nft list ruleset")[1]
    t.rec("U3.nft", "PASS" if f'"{DEV}"' in rules else "FAIL", f'the nftables rules name "{DEV}"')
    try:
        with open("/etc/kea/kea-dhcp4.conf") as fh:
            ifs = json.load(fh)["Dhcp4"]["interfaces-config"]["interfaces"]
    except (OSError, ValueError, KeyError) as ex:
        ifs = f"unreadable: {ex}"
    t.rec("U3.kea", "PASS" if isinstance(ifs, list) and any(DEV in i for i in ifs) else "FAIL", f"Kea interfaces: {ifs}")


def w_prep(ctx):
    ctx.t.run("svc.clic", lambda: (L.http_json(WEB, 8081) is not None, "clic http/8081 answers"))


def probe_unanswered(t, ifn, label, tid):
    """A DHCP discover on `ifn` inside the client namespace gets no answer: the VLAN does not leak."""
    print(f"U12: DHCP discover on {ifn} ({label})", flush=True)
    # a hard limit: a probe that blocks (rather than times out) must not hold the job until its limit
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("the probe blocked")))
    signal.alarm(30)
    try:
        with L.in_ns(NS):
            got = dhcpc.discover_request(ifn, dhcpc.random_mac(7), timeout=5)
        t.rec(tid, "FAIL", f"{label} DHCP got a lease {got.ip}: the VLAN leaks")
    except dhcpc.DhcpError:
        t.rec(tid, "PASS", f"{label} DHCP gets no answer")
    except Exception as ex:      # noqa: BLE001  a crash or a blocked probe is a result, not a hang
        t.rec(tid, "ERROR", f"{label} DHCP probe: {type(ex).__name__}: {ex}")
    finally:
        signal.alarm(0)


def c_clients(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t, nic=NIC)
    t.run("client.ns", c.setup_ns)
    L.sh(f"ip link add link {NIC} name vl{VID} type vlan id {VID} && ip link set vl{VID} up", ns=NS)
    with L.in_ns(NS):
        lease = dhcpc.discover_request(f"vl{VID}", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
    ctx.data["lease"] = lease
    t.rec("U10.res", "PASS" if lease.ip == RES else "FAIL", f"reserved MAC got {lease.ip} over VLAN {VID} (want {RES})")
    t.rec("U10.opts", "PASS" if lease.router == [LAN] and LAN in lease.dns and lease.domain == DOMAIN else "FAIL",
          f"router={lease.router} dns={lease.dns} domain={lease.domain} (want {LAN}, {DOMAIN})")
    c.nic = f"vl{VID}"
    c.configure(lease)
    t.run("U11.gw", lambda: (L.ping_stats(LAN, 3, ns=NS)[1] == 3, f"ping the firewall {LAN} over the VLAN"))
    t.run("U11.mtu", lambda: (L.ping_stats(LAN, 2, ns=NS, size=1472)[1] == 2, "a 1500-byte packet to the firewall (1504-byte tagged frame)"))
    t.run("U11.nat", lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3, f"ping clic {WEB} (the WAN side) through the firewall"))
    t.run("U11.http", lambda: (L.http_json(WEB, 8081, ns=NS) is not None, f"http to clic:8081 through the NAT from {lease.ip}"))

    def dns():
        for n in range(1, 4):        # the first recursive query through a freshly applied resolver can time out (phase V, runs 56, 57, 61)
            st, fl, ans, rc, raw = L.dig(LAN, "example.com", ns=NS)
            if st == "NOERROR" and ans:
                return True, f"example.com via {LAN} -> {st} {[a[-1] for a in ans][:2]} (try {n})"
            time.sleep(3)
        return False, f"example.com via {LAN} -> {st} after 3 tries"

    t.run("U11.dns", dns)

    def local():
        st, fl, ans, rc, raw = L.dig(LAN, f"{rigcfg.CLIENT_NAME}.{DOMAIN}", ns=NS)
        return st == "NOERROR" and any(RES in " ".join(a) for a in ans), f"{rigcfg.CLIENT_NAME}.{DOMAIN} -> {[a[-1] for a in ans]} ({st})"

    t.run("U11.local", local)
    # U12: the same wire without the tag, and another tag, are not served
    c.nic = NIC
    L.sh(f"ip link add link {NIC} name vl{WRONG_VID} type vlan id {WRONG_VID} && ip link set vl{WRONG_VID} up", ns=NS)
    probe_unanswered(t, NIC, "untagged", "U12.untagged")
    probe_unanswered(t, f"vl{WRONG_VID}", f"VLAN {WRONG_VID}", "U12.wrong-vid")
    L.sh(f"ip link del vl{WRONG_VID}", ns=NS)


def d_counters(ctx):
    rc, out = L.sh(f"ip -s -j link show {DEV}")
    try:
        st = json.loads(out)[0]["stats64"]
        ok = st["rx"]["packets"] > 10 and st["tx"]["packets"] > 10
        ctx.t.rec("U13", "PASS" if ok else "FAIL", f"{DEV} counted rx {st['rx']['packets']} / tx {st['tx']['packets']} packets")
    except (ValueError, IndexError, KeyError):
        ctx.t.rec("U13", "FAIL", out[-200:])


def blocks():
    return [Block("apply", {"hostc": d_apply, "clic": w_prep}, timeout=1500),
            Block("state", {"hostc": d_state}, timeout=300),
            Block("clients", {"cli2": c_clients}, timeout=600),
            Block("counters", {"hostc": d_counters}, timeout=300)]


def cleanup(node, t):
    """hostc rolls back (the VLAN goes, isonet2 is plain again); cli2 gives ens19 back from netns `lan`; clic changed nothing."""
    if node == "hostc":
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli2":
        c = L.Client(node, t, nic=NIC)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        t.skip("cleanup", "clic changed nothing")
    return t.done()
