#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase H: internal BGP on the vip-ha pair (rig-suite.yml, `phases: H`), ids `H.<id>`. WRITTEN, FIRST RUN PENDING.

Q-RTG-1 H2 (owner, 2026-11-16: "H2 seems best - mark it up for intense rig work"; "use the cli1, cli2 and sa-cli nodes with remote netns"): both nodes speak BGP all
the time, the standby's routes carry the role penalty (AS-path prepend, R-RTG-8) and the next hop is the LAN VIP, so a role change moves the traffic with the VIP and
no session is reset. docs/dev/design/bird-routing.md "The BGP rig plan", blocks H1 to H5 (H6 split brain and H7 config sync need more of the rig and come after).

    hosta, hostb   the pair (rigcfg.bgp_ha): `routing.bgp` with one neighbor, `core`, on the LAN
    cli1           the LAN client in netns `lan` (phase B's fixture) and, by tests/rig/bgpfix.py, the remote networks: netns `bgpcore` (a macvlan of the LAN NIC, BIRD, AS 65100,
                   192.168.17.31, a session with each node) with `bgpfar1`, `bgpfar2` behind it (10.200.1.10, 10.200.2.10, a TCP echo on 7007)
    cliw           the coordinator (changes nothing)

    H1  both nodes Established with the core; the core's best path to a far network is the MASTER's, the standby's path is longer by the prepend (BIRD on the core)
    H2  the next hop is the VIP: the far networks are reached from the LAN client through the VIP whichever node the core picked (ping and TCP echo)
    H3  FAILOVER UNDER TRAFFIC: a TCP echo to far1 runs every 250 ms from the LAN client; keepalived stops on the MASTER; the longest gap is recorded and bounded
        (VRRP's own time plus slack, R-HA-4), hostb becomes MASTER, the core prefers hostb's path, and NO session of either node was reset (BIRD's `Since` is unchanged)
    H4  failback: keepalived starts again on hosta, it preempts, the traffic gap is bounded again, the paths swap back, still no session reset
    H5  `birdc configure` on a role change does not drop a session (a role file, not a restart): the same `Since` and the role file's `DMZ_STANDBY` follows the role
    The default route (owner, 2026-11-25: "when we're running routing as a firewall, we need to advertise ourselves as the default route over BGP"; report-60): both
    nodes have `default_originate`, the core has NO static default and puts the BGP default into its kernel table (bgpfix.core_conf learn_default).
        H1.default      the core's kernel default comes from BGP (proto bird) with the VIP as next hop, and the standby's path to 0.0.0.0/0 is longer
        H2.far-wan      far1 reaches the coordinator beyond the WAN through that default and the pair's NAT (lan.remote_networks, R-NAT-7); again after the
                        failover (H3.far-wan) and the failback (H4.far-wan)

The failover blocks hand over through the coordinator's key-value store (W.kv_put and kv_get): cli1 starts the probe, hosta acts, hostb confirms it is MASTER.
"""
import json
import os
import re
import sys
import time

import bgpfix as F
import dhcpc
import ispfix
import rigcfg
import rigprofile
import suite_b as B
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
NIC = "ens19"
LAN_NET = "192.168.17.0/24"
VIP = "192.168.17.1"
CORE_IP = F.core_address(LAN_NET)
CORE_CTL = "/run/bgpcore.ctl"
PROTO = "dmzbgp_core"
ECHO_PORT = 7007
ESTABLISH_S = 45
GAP_LIMIT_S = 15.0            # R-HA-4: VRRP detects a stopped master in about 3.6 s; the probe interval, ARP and the TCP connect add the rest (derived, generous)
ROLE_FILE = "/etc/bird/dmz-role.conf"
PEERS = {"hosta": "192.168.17.2", "hostb": "192.168.17.3"}
PROBE_S = 0.25


# ------------------------------------------------------------------ pure judges (tests/test_rig_bgp_suite.py)
def protocol_since(text, name=PROTO):
    """`birdc show protocols` -> the Since column of protocol `name`, None when it is not listed."""
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 6 and p[0] == name and p[1] == "BGP":
            return p[4]
    return None


def best_path_peer(text):
    """`birdc show route ... all` on the core -> the name of the protocol that carries the best route (the line starting with `*` or the `[proto ...` of the first
    entry): BIRD prints `10.200.1.0/24 unicast [hosta 12:00:01] * (100) [AS65001i]`; the entry with the `*` is the best."""
    best = None
    for ln in (text or "").splitlines():
        m = re.search(r"\[(\w+) [\d:.]+(?: from [\d.]+)?\] \*", ln)
        if m:
            best = m.group(1)
            break
    return best


def path_lengths(text):
    """`birdc show route ... all` on the core -> {protocol: number of ASes in its BGP.as_path} for each path shown."""
    out, cur = {}, None
    for ln in (text or "").splitlines():
        m = re.search(r"\[(\w+) [\d:.]+(?: from [\d.]+)?\]", ln)
        if m:
            cur = m.group(1)
        m = re.search(r"(?:bgp_path|BGP\.as_path):\s*([\d ]*)", ln)    # BIRD 3 prints bgp_path
        if m and cur:
            out[cur] = len(m.group(1).split())
    return out


def longest_gap(records):
    """[(monotonic time, value or None)] -> the longest stretch (s) between two successful samples (a failed sample is a gap), 0.0 when nothing failed."""
    worst, last_ok = 0.0, None
    for t0, v in records:
        if v is None:
            continue
        if last_ok is not None:
            worst = max(worst, t0 - last_ok)
        last_ok = t0
    return worst


def role_standby(text):
    """The role file's `define DMZ_STANDBY = true|false;` -> True, False or None."""
    m = re.search(r"define\s+DMZ_STANDBY\s*=\s*(true|false)\s*;", text or "")
    return None if not m else m.group(1) == "true"



def show(label, cmds, ns=None, lines=40):
    """The evidence also goes to the job log in a group (the lab's BIRD state is no secret; Loki gets the same through L.diag_private): a failed BGP check is
    unreadable without the protocol and route tables of both ends."""
    print(f"::group::{label}", flush=True)
    for c in cmds:
        rc, out = L.sh(c, ns=ns, timeout=30) if ns else L.sh(c, timeout=30)
        print(f"$ {c}\n" + "\n".join(out.splitlines()[:lines]), flush=True)
    print("::endgroup::", flush=True)


def wait_until(fn, limit, step=1.0):
    t0 = time.time()
    while True:
        v = fn()
        if v:
            return v, time.time() - t0
        if time.time() - t0 >= limit:
            return False, time.time() - t0
        time.sleep(step)



def check_bird_native(t):
    """R-RTG-11: BIRD is native: dmzd renders its main configuration and links /etc/bird.conf to it, and the unit is running after the apply; nothing is copied by hand."""
    rc, out = L.sh("readlink /etc/bird.conf; systemctl is-active bird.service")
    lines = out.split()
    ok = lines[:1] == ["/etc/bird/dmz-bird.conf"] and lines[-1:] == ["active"]
    t.rec("bird.native", "PASS" if ok else "FAIL", f"/etc/bird.conf -> {lines[:1]}, bird.service {lines[-1:]} (dmzd owns BIRD's main configuration while routing: has no bird: block)")
    return ok


# ------------------------------------------------------------------ pair side
def birdc(cmd):
    return L.sh(f"birdc {cmd}", timeout=20)[1]


def my_state():
    return protocol_state_of(birdc("show protocols"))


def protocol_state_of(text):
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 6 and p[0] == PROTO and p[1] == "BGP":
            return p[5]
    return None


def since():
    return protocol_since(birdc("show protocols"))


def diag(ctx, label):
    cmds = ["birdc show protocols all", "birdc show route all", "cat /etc/bird/dmz-role.conf", "ip route show", "nft list chain inet dmz input | head -n 60",
            "journalctl -u bird --no-pager -n 40"]
    L.diag_private(ctx.t, f"h.diag.{label}.{ctx.node}", cmds)
    show(f"h.diag.{label}.{ctx.node}", cmds)


def h_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(B.SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    ctx.data["macs"] = macs
    cfg = rigcfg.bgp_ha_shared(ctx.node, macs) if rigprofile.PROFILE == "sa" else rigcfg.bgp_ha(ctx.node, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    if not L.pair_now(ctx, d):
        t.rec("H.pair", "FAIL", f"{ctx.node}: the pair did not pin or the apply after it failed")
        ctx.broken = True
        return
    check_bird_native(t)
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("H.idempotent", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def w_prep(ctx):
    ctx.t.run("svc.cliw", lambda: (L.http_json(L.COORD_HOST, 8081) is not None, "cliw services answer"))


# ------------------------------------------------------------------ client side
def core_birdc(cmd):
    return L.sh(f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} {cmd}")[1]


def c_fixture(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    lease, secs = L.lease_retry(NIC, rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS)
    c.lease = lease
    c.configure(lease)
    ctx.data["lease"] = lease
    t.rec("H.lease", "PASS" if lease.router == [VIP] else "FAIL", f"the LAN client got {lease.ip}, router {lease.router} (the VIP {VIP}) after {secs:.0f} s")
    if not L.sh("command -v bird")[1].strip():
        rc, out = L.sh("pacman -S --needed --noconfirm bird", timeout=300)
        if rc:
            t.rec("fixture.bird", "ERROR", f"bird is not installed on cli1 and pacman failed: {out[-160:]}")
            ctx.broken = True
            return
    for cmd in F.setup_commands(NIC, LAN_NET, 24, VIP, parent_ns=NS):
        rc, out = L.sh(cmd)
        if rc:
            t.rec("fixture.build", "ERROR", f"{cmd}: {out[-160:]}")
            ctx.broken = True
            return
    L.sh(F.client_route_command(lease.ip, VIP))
    conf = F.core_conf(CORE_IP, [("hosta", PEERS["hosta"], rigcfg.BGP_ASN), ("hostb", PEERS["hostb"], rigcfg.BGP_ASN)], log="stderr all")
    with open("/etc/bgpcore.conf", "w") as fh:
        fh.write(conf)
    L.sh(f"rm -f {CORE_CTL}")
    ok, out = L.systemd_run("rig-bgp-core", f"bird -f -c /etc/bgpcore.conf -s {CORE_CTL}", ns=F.CORE_NS, restart=True)
    t.rec("fixture.core", "PASS" if ok else "ERROR", f"BIRD in {F.CORE_NS}: {out[-120:]}")
    for name, (ns, net, host, gw) in F.FAR.items():
        with open(f"/etc/bgp-echo-{name}.py", "w") as fh:
            fh.write("import socketserver as s\nclass H(s.BaseRequestHandler):\n    def handle(self):\n        self.request.sendall(self.request.recv(4096))\n"
                     f"s.ThreadingTCPServer.allow_reuse_address = True\ns.ThreadingTCPServer(('0.0.0.0', {ECHO_PORT}), H).serve_forever()\n")
        ok, out = L.systemd_run(f"rig-bgp-echo-{name}", f"python3 /etc/bgp-echo-{name}.py", ns=ns, restart=True)
        t.rec(f"fixture.echo.{name}", "PASS" if ok else "FAIL", f"TCP echo on {host}:{ECHO_PORT} in {ns}")


def echo_ok(dst):
    py = ("import socket;s=socket.create_connection((%r,%d),timeout=1.5);s.sendall(b'bgp-rig');d=s.recv(64);print('OK' if d==b'bgp-rig' else 'BAD')" % (dst, ECHO_PORT))
    return "OK" in L.sh(f"python3 -c \"{py}\"", ns=NS, timeout=10)[1]


def ping_ok(dst, n=3):
    # one retry: the client's first ARP for the VIP can still be INCOMPLETE right after the apply (run 506: "Destination Host Unreachable" for the first
    # host, the echo and the next ping passed seconds later)
    if L.ping_stats(dst, n, ns=NS)[1] == n:
        return True
    time.sleep(3)
    return L.ping_stats(dst, n, ns=NS)[1] == n


# ------------------------------------------------------------------ H1, H2
def d_sessions(ctx):
    t = ctx.t
    ok, secs = wait_until(lambda: my_state() == "Established", ESTABLISH_S)
    t.rec("H1.session", "PASS" if ok else "FAIL", f"{ctx.node}'s session {PROTO} is Established {secs:.0f} s after the apply: {my_state()}")
    if not ok:
        diag(ctx, "h1")
        ctx.broken = True
        return
    ctx.data["since0"] = since()
    rf = open(ROLE_FILE).read() if os.path.exists(ROLE_FILE) else ""
    # R-RTG-8, Q-RTG-5 (decided 2026-11-30): the gate owns the file's content, so it follows the VRRP state; the configured role only seeds it before a state exists
    st = open("/run/dmz/ha.state").read().strip().upper() if os.path.exists("/run/dmz/ha.state") else ""
    want = (st == "BACKUP") if st in ("MASTER", "BACKUP") else ctx.node == "hostb"
    t.rec("H1.role-file", "PASS" if role_standby(rf) == want else "FAIL", f"{ROLE_FILE} says DMZ_STANDBY={role_standby(rf)} on {ctx.node} in state {st or 'none'} (want {want})")
    W.kv_put(ctx, f"h.since0.{ctx.node}", ctx.data["since0"])


def c_paths(ctx):
    t = ctx.t
    ok, secs = wait_until(lambda: all(F.parse_protocols(core_birdc("show protocols")).get(n) == "Established" for n in ("hosta", "hostb")), ESTABLISH_S)
    t.rec("H1.core", "PASS" if ok else "FAIL", f"the core has both sessions Established ({secs:.0f} s): {F.parse_protocols(core_birdc('show protocols'))}")
    # the prefix both nodes announce is the LAN (redistribute: connected); the far networks are the core's own
    ok, _ = wait_until(lambda: len(path_lengths(core_birdc(f"show route {LAN_NET} all"))) >= 2, 30)
    # run 917: the sessions come up while hosta is still BACKUP or FAULT (the hold file), so both paths carry the prepend for a few seconds; the
    # primary's path is shorter once it is MASTER and the gate rewrote its role file
    wait_until(lambda: (lambda n: n.get("hostb", 0) > n.get("hosta", 99))(path_lengths(core_birdc(f"show route {LAN_NET} all"))), 30)
    routes = core_birdc(f"show route {LAN_NET} all")
    lens, best = path_lengths(routes), best_path_peer(routes)
    t.rec("H1.best", "PASS" if best == "hosta" else "FAIL", f"the core's best path to {LAN_NET} is {best} (the MASTER, hosta)")
    t.rec("H1.prepend", "PASS" if lens.get("hostb", 0) > lens.get("hosta", 99) else "FAIL", f"AS-path lengths {lens}: the standby's is longer (R-RTG-8)")
    if not lens.get("hostb", 0) > lens.get("hosta", 99):
        show("h.diag.h1.core", [f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route {LAN_NET} all"])
    if not (best == "hosta" and ok):
        cmds = [f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show protocols all", f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route all"]
        L.diag_private(t, "h.diag.core", cmds)
        show("h.diag.core", cmds)


def far_wan(ctx, tid, when):
    """far1 (behind the core, reachable only by BGP) pings the coordinator beyond the WAN: the core's only default is the one BGP brought from the pair."""
    ns, host = F.FAR["far1"][0], F.FAR["far1"][2]
    dst = far_target()
    ok = L.ping_stats(dst, 3, ns=ns)[1] == 3
    if not ok:
        time.sleep(3)
        ok = L.ping_stats(dst, 3, ns=ns)[1] == 3
    ctx.t.rec(tid, "PASS" if ok else "FAIL", f"{when}: far1 ({host}) reaches {dst} beyond the WAN through the BGP default and the pair's NAT")
    if not ok:
        show(f"h.diag.{tid}", [f"ip -n {F.CORE_NS} route show default", f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route 0.0.0.0/0 all",
                               f"ip -n {ns} route get {dst}"])


def far_target(sa=None):
    """What is beyond the WAN. rig-1: the coordinator (the WAN is ens18). rig-sa: the coordinator is on the underlay, a connected network of the pair,
    so a far host's packets left un-NATed through ens18 and got no answer (run 906); beyond the shared WAN is the fake ISP's service address."""
    sa = rigprofile.PROFILE == "sa" if sa is None else sa
    return ispfix.PROFILES["cliw"]["svc"] if sa else L.COORD_HOST


def c_default(ctx):
    t = ctx.t
    ok, secs = wait_until(lambda: F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1]) == (VIP, "bird"), 30)
    gw, proto = F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1])
    t.rec("H1.default", "PASS" if ok else "FAIL", f"the core's default route: via {gw}, proto {proto} after {secs:.0f} s (want via the VIP {VIP}, from BGP: R-RTG-7, R-RTG-8)")
    wait_until(lambda: (lambda n: n.get("hostb", 0) > n.get("hosta", 99))(path_lengths(core_birdc("show route 0.0.0.0/0 all"))), 30)   # as H1.prepend (run 917)
    lens = path_lengths(core_birdc("show route 0.0.0.0/0 all"))
    t.rec("H1.default-prepend", "PASS" if lens.get("hostb", 0) > lens.get("hosta", 99) else "FAIL", f"AS-path lengths of the default {lens}: the standby's is longer")


def c_traffic(ctx):
    t = ctx.t
    far_wan(ctx, "H2.far-wan", "with hosta MASTER")
    for name, (ns, net, host, gw) in F.FAR.items():
        t.run(f"H2.ping.{name}", lambda h=host: (ping_ok(h), f"ping {h} from the LAN client through the VIP, the MASTER and the core"))
        if not ping_ok(host, 2):   # run 495: ping failed while the TCP echo to the same host passed; the evidence says where the echo reply goes
            show(f"h.diag.ping.{name}", [f"ping -n -c 3 -W 1 {host}", f"ip route get {host}", "ip neigh", "ip -s link show"], ns=NS, lines=25)
        t.run(f"H2.echo.{name}", lambda h=host: (echo_ok(h), f"TCP echo to {h}:{ECHO_PORT}"))
    j = core_birdc(f"show route {LAN_NET} all")
    t.rec("H2.next-hop", "PASS" if f"via {VIP}" in j and not any(f"via {a}" in j for a in PEERS.values()) else "FAIL",
          f"the core's path to {LAN_NET} has the VIP as its next hop, not a node address: {[ln.strip() for ln in j.splitlines() if 'via ' in ln][:2]}")


# ------------------------------------------------------------------ H3 and H4: the role swap under traffic
def probe_start(ctx):
    pr = L.Prober(lambda: True if echo_ok(F.FAR["far1"][2]) else None, interval=PROBE_S)
    pr.start()
    ctx.data["prober"] = pr


def probe_stop(ctx, tid, limit=GAP_LIMIT_S):
    pr = ctx.data.pop("prober")
    pr.stop()
    time.sleep(1)
    gap = longest_gap(pr.records)
    n_ok = len(pr.values())
    ctx.t.rec(tid, "PASS" if n_ok > 20 and gap <= limit else "FAIL", f"TCP echo to far1 every {PROBE_S} s: longest gap {gap:.1f} s (limit {limit}), {n_ok} answers in {len(pr.records)} samples")


def c_failover(ctx):
    t = ctx.t
    probe_start(ctx)
    time.sleep(5)
    W.kv_put(ctx, "h.probe.on", "1")
    W.kv_get(ctx, "h.stopped", 120)
    W.kv_get(ctx, "h.master.b", 120)
    time.sleep(12)                      # the role file, the route preference and the traffic settle
    probe_stop(ctx, "H3.gap")
    wait_until(lambda: best_path_peer(core_birdc(f"show route {LAN_NET} all")) == "hostb", 30)
    routes = core_birdc(f"show route {LAN_NET} all")
    best = best_path_peer(routes)
    if best != "hostb":
        show("h.diag.h3.core", [f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route {LAN_NET} all"])
    t.rec("H3.core-prefers-b", "PASS" if best == "hostb" else "FAIL", f"after the failover the core's best path is {best} (hostb is the MASTER now): {path_lengths(routes)}")
    t.run("H3.reach", lambda: (echo_ok(F.FAR["far2"][2]), "far2 reachable through the new MASTER"))
    far_wan(ctx, "H3.far-wan", "after the failover (hostb MASTER)")


def d_failover(ctx):
    t = ctx.t
    if ctx.node == "hosta":
        W.kv_get(ctx, "h.probe.on", 120)
        L.sh("systemctl stop keepalived")
        t.rec("H3.stopped", "PASS", "keepalived stopped on the MASTER (hosta)")
        W.kv_put(ctx, "h.stopped", "1")
        time.sleep(25)
    else:
        W.kv_get(ctx, "h.stopped", 120)
        st = B.wait_state(ctx.dut, "MASTER", 45)
        t.rec("H3.master", "PASS" if st == "MASTER" else "FAIL", f"hostb became {st} after keepalived stopped on hosta")
        W.kv_put(ctx, "h.master.b", "1")
        ok, secs = wait_until(lambda: role_standby(open(ROLE_FILE).read()) is False, 30)
        t.rec("H5.role-follows", "PASS" if ok else "FAIL", f"hostb's role file says DMZ_STANDBY=false {secs:.0f} s after it became MASTER")
        # run 495: the file followed at once but the core's path stayed prepended; this shows what BIRD did with it (and what the gate says when run by hand)
        time.sleep(5)
        show("h.diag.h5.bird", ["birdc show status", f"cat {ROLE_FILE}", f"birdc show protocols all {PROTO}", "sh -x /usr/lib/dmz/ha/bird-gate.sh 2>&1 | tail -20", "birdc show status"], lines=30)
        time.sleep(15)
    t.rec("H5.no-reset", "PASS" if since() == ctx.data.get("since0") and my_state() == "Established" else "FAIL",
          f"{ctx.node}'s session was not reset by the role change: Since {ctx.data.get('since0')} -> {since()}, state {my_state()}")


def c_failback(ctx):
    t = ctx.t
    probe_start(ctx)
    time.sleep(5)
    W.kv_put(ctx, "h.fb.on", "1")
    W.kv_get(ctx, "h.master.a", 150)
    time.sleep(12)
    probe_stop(ctx, "H4.gap")
    wait_until(lambda: best_path_peer(core_birdc(f"show route {LAN_NET} all")) == "hosta", 30)
    routes = core_birdc(f"show route {LAN_NET} all")
    best = best_path_peer(routes)
    if best != "hosta":
        show("h.diag.h4.core", [f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route {LAN_NET} all"])
    t.rec("H4.core-prefers-a", "PASS" if best == "hosta" else "FAIL", f"after the failback the core's best path is {best}: {path_lengths(routes)}")
    sess = F.parse_protocols(core_birdc("show protocols"))
    t.rec("H4.core-sessions", "PASS" if sess.get("hosta") == "Established" and sess.get("hostb") == "Established" else "FAIL", f"the core's sessions after the failback: {sess}")
    far_wan(ctx, "H4.far-wan", "after the failback (hosta MASTER)")


def d_failback(ctx):
    t = ctx.t
    if ctx.node == "hosta":
        W.kv_get(ctx, "h.fb.on", 120)
        L.sh("systemctl start keepalived")
        if rigprofile.PROFILE == "sa":        # shared-ha does not preempt (R-HA-25): hosta comes back as BACKUP and the owner's takeback command moves the WAN
            B.wait_state(ctx.dut, "BACKUP", 60)
            time.sleep(5)
            rc, out = ctx.dut.dmzctl(["ha", "takeback"])
            print(f"dmzctl ha takeback: rc={rc} {out[-200:]}", flush=True)
        st = B.wait_state(ctx.dut, "MASTER", 90)
        t.rec("H4.master", "PASS" if st == "MASTER" else "FAIL", f"hosta is {st} again ({'takeback' if rigprofile.PROFILE == 'sa' else 'preempt'})")
        W.kv_put(ctx, "h.master.a", "1")
        ok, secs = wait_until(lambda: role_standby(open(ROLE_FILE).read()) is False, 30)
        t.rec("H4.role-file", "PASS" if ok else "FAIL", f"hosta's role file says DMZ_STANDBY=false {secs:.0f} s after it preempted")
        time.sleep(15)
    else:
        W.kv_get(ctx, "h.master.a", 150)
        ok, secs = wait_until(lambda: role_standby(open(ROLE_FILE).read()) is True, 30)
        t.rec("H4.role-file", "PASS" if ok else "FAIL", f"hostb's role file says DMZ_STANDBY=true again {secs:.0f} s after hosta preempted")
        time.sleep(15)
    t.rec("H4.no-reset", "PASS" if since() == ctx.data.get("since0") and my_state() == "Established" else "FAIL",
          f"{ctx.node}'s session survived the failback: Since {ctx.data.get('since0')} -> {since()}, state {my_state()}")


def h_end(ctx):
    L.sh("systemctl start keepalived")


def blocks(sa=None):
    sa = rigprofile.PROFILE == "sa" if sa is None else sa
    pre = [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
           Block("fixture", {"cliw": W.w_fixture}, timeout=300)] if sa else []
    post = [Block("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, timeout=600)] if sa else []
    return pre + [Block("apply", {"hosta": h_apply, "hostb": h_apply, "cli1": c_fixture, "cliw": w_prep}, timeout=2400)] + post + [
            Block("sessions", {"hosta": d_sessions, "hostb": d_sessions, "cli1": c_paths}, timeout=400),
            Block("default", {"cli1": c_default}, timeout=120),
            Block("traffic", {"cli1": c_traffic}, timeout=300),
            Block("failover", {"hosta": d_failover, "hostb": d_failover, "cli1": c_failover}, timeout=600),
            Block("failback", {"hosta": d_failback, "hostb": d_failback, "cli1": c_failback}, timeout=600),
            Block("final", {"hosta": h_end, "hostb": h_end}, timeout=120)]


def cleanup(node, t):
    """The DUTs roll back; cli1 removes the fixture and gives ens19 back; cliw changed nothing."""
    if node in ("hosta", "hostb"):
        L.sh("systemctl start keepalived 2>/dev/null")
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli1":
        for u in ("rig-bgp-core", "rig-bgp-echo-far1", "rig-bgp-echo-far2"):
            L.sh(f"systemctl stop {u}.service 2>/dev/null")
        for cmd in F.teardown_commands():
            L.sh(cmd)
        c = L.Client(node, t)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        if rigprofile.PROFILE == "sa":                      # the shared-WAN port (phase W's fake ISP fixture), as suite.py cleanup does for the other phases
            L.sh(f"{sys.executable} {os.path.dirname(os.path.abspath(__file__))}/ispfix.py teardown; ip link del swm0 2>/dev/null; ip netns del ispt 2>/dev/null")
        t.skip("cleanup", "cliw keeps the coordinator until the last phase")
    return t.done()
