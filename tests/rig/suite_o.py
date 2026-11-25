#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase O: four BGP peers in a routing zone on the vip-ha pair (rig-suite.yml, `phases: O`), ids `O.<id>`. PASSED on its first run (run 586, 2026-11-17: 69 pass, 0 fail).

The owner's OPNsense has four BGP peers in a routing DMZ and many remote networks behind them (2026-11-17); no phase had run BGP with more than one neighbor. The pair is
rigcfg.bgp_ha_multi (one neighbor and one import filter per peer, each accepting only that peer's own far network). cli1 builds four peers (tests/rig/bgpmulti.py: BIRD in
a namespace on a macvlan of the LAN NIC, AS 65101..65104, <lan>.31..34, a far network 10.211..214.1.0/24 behind each) and, as in phase H, the LAN client.

    O1  every node has all four sessions Established, and every peer has both (8 sessions)
    O2  each peer's own far network is learned from that peer only; the network a peer LEAKS (the next peer's far network) is refused: the node's route to it comes from its owner only
    O3  the far hosts are reached from the LAN client through the VIP (ping and TCP echo), all four
    O4  the standby's paths are the longer ones on every peer (R-RTG-8): each peer prefers the MASTER's path
    O6  the firewall admits tcp 179 from each peer's address and from nowhere else (the input chain, docs/admin/BGP.md), and a LAN host that is no peer is refused
    O7  one peer goes down (its BIRD stopped): its session leaves Established and its far network is withdrawn on both nodes, while the other three sessions and routes stay
        (no session reset); when it returns, all sessions are Established again and each far network comes from its owner only
    O5  a role change (keepalived stopped on the MASTER) resets no session of either node (BIRD's `Since` is unchanged) and every far host stays reachable; failback likewise
    O8  the default route (owner, 2026-11-25; report-60): every neighbor has `default_originate` and no peer has a static default; each peer's kernel default comes
        from BGP with the VIP as next hop, and each far host reaches the coordinator beyond the WAN through it and the pair's NAT (lan.remote_networks, R-NAT-7);
        again after the failover and the failback (O8.far-wan.after)
"""
import os
import re
import time

import bgpmulti as M
import rigcfg
import suite_b as B
import suite_h as H
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
NIC = "ens19"
LAN_NET = "192.168.17.0/24"
VIP = "192.168.17.1"
PEERS = {"hosta": "192.168.17.2", "hostb": "192.168.17.3"}
PS = M.peers(LAN_NET)
ECHO_PORT = 7007
ESTABLISH_S = 60


# ------------------------------------------------------------------ pure judges (tests/test_rig_bgp_multi_suite.py)
def proto_name(p):
    """The protocol dmzd renders on the pair for peer p (R-RTG-5): dmzbgp_<neighbor name>."""
    return f"dmzbgp_{p['name']}"


def states(text):
    """`birdc show protocols` -> {protocol name: state} for the BGP protocols."""
    out = {}
    for ln in (text or "").splitlines():
        w = ln.split()
        if len(w) >= 6 and w[1] == "BGP":
            out[w[0]] = w[5]
    return out


def sinces(text):
    """`birdc show protocols` -> {protocol name: Since column} for the BGP protocols."""
    out = {}
    for ln in (text or "").splitlines():
        w = ln.split()
        if len(w) >= 6 and w[1] == "BGP":
            out[w[0]] = w[4]
    return out


def route_sources(text):
    """`birdc show route <net> all` -> the protocols that carry a route to it, in order of appearance (BIRD prints `<net> unicast [dmzbgp_peer1 12:00:01] * ...`)."""
    out = []
    for ln in (text or "").splitlines():
        m = re.search(r"\[(\w+) [\d:.]+(?: from [\d.]+)?\]", ln)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def judge_sessions(st, ps=PS):
    """(ok, detail): every peer's protocol is Established in the states `st` of a node."""
    bad = {proto_name(p): st.get(proto_name(p)) for p in ps if st.get(proto_name(p)) != "Established"}
    return (not bad), (f"all {len(ps)} Established" if not bad else f"not Established: {bad}")


def judge_leaks(sources_of, ps=PS):
    """sources_of: {net: [protocols that carry it on a node]}. Each peer's far network must come from that peer alone; nothing else (the leak) may be a source."""
    bad = {}
    for p in ps:
        got = sources_of.get(p["far_net"], [])
        if got != [proto_name(p)]:
            bad[p["far_net"]] = got
    return (not bad), (f"each far network comes from its owner only" if not bad else f"wrong sources (net: protocols): {bad}")


def judge_179(chain, peer_addrs):
    """(ok, detail): `nft list chain inet dmz input` accepts tcp dport 179 from each address in peer_addrs and from no other source; a 179 rule with no `ip saddr`
    would admit the whole network (docs/admin/BGP.md: from each neighbor's address and nowhere else)."""
    srcs, open_rules = [], 0
    for ln in (chain or "").splitlines():
        if not re.search(r"tcp dport (179|\{[^}]*\b179\b[^}]*\})\b.*\baccept\b", ln):
            continue
        m = re.search(r"ip saddr (\{[^}]*\}|[\d./]+)", ln)
        if not m:
            open_rules += 1
            continue
        srcs += re.findall(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", m.group(1))
    bad = sorted(set(srcs) ^ set(peer_addrs))
    ok = not bad and not open_rules
    return ok, (f"tcp 179 accepted from exactly {sorted(set(srcs))}" if ok else f"tcp 179 sources {sorted(set(srcs))}, wanted {sorted(peer_addrs)} (differ: {bad}); rules without a source: {open_rules}")


def judge_withdrawn(sources_of, st, down, ps=PS):
    """(ok, detail) on a node while peer `down` is stopped: that peer's session is not Established and its far network has no source; every other peer is Established and
    still the sole source of its own far network."""
    bad = {}
    for p in ps:
        n = proto_name(p)
        if p is down:
            if st.get(n) == "Established" or sources_of.get(p["far_net"]):
                bad[p["name"]] = (st.get(n), sources_of.get(p["far_net"]))
        elif st.get(n) != "Established" or sources_of.get(p["far_net"], []) != [n]:
            bad[p["name"]] = (st.get(n), sources_of.get(p["far_net"]))
    return (not bad), (f"{down['name']} withdrawn, the other {len(ps) - 1} untouched" if not bad else f"wrong (peer: (state, sources)): {bad}")


# ------------------------------------------------------------------ the pair
def o_apply(ctx):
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
    rc, _ = d.apply(rigcfg.bgp_ha_multi(ctx.node, macs, len(PS)), "apply")
    if rc:
        ctx.broken = True
        return
    if not L.pair_now(ctx, d):
        t.rec("O.pair", "FAIL", f"{ctx.node}: the pair did not pin or the apply after it failed")
        ctx.broken = True
        return
    H.check_bird_native(t)


def d_sessions(ctx):
    t = ctx.t
    ok, secs = H.wait_until(lambda: judge_sessions(states(H.birdc("show protocols")))[0], ESTABLISH_S)
    st = states(H.birdc("show protocols"))
    t.rec("O1.sessions", "PASS" if ok else "FAIL", f"{ctx.node}: {judge_sessions(st)[1]} after {secs:.0f} s")
    if not ok:
        H.show("o.diag.o1", ["birdc show protocols", "birdc show route"], lines=40)
        ctx.broken = True
        return
    ctx.data["since0"] = sinces(H.birdc("show protocols"))
    nets = [p["far_net"] for p in PS]
    ok, secs = H.wait_until(lambda: all(route_sources(H.birdc(f"show route {n} all")) for n in nets), 30)
    src = {n: route_sources(H.birdc(f"show route {n} all")) for n in nets}
    good, detail = judge_leaks(src)
    t.rec("O2.accepted", "PASS" if good else "FAIL", f"{ctx.node}: {detail}")
    leaks = {p["leak"]: route_sources(H.birdc(f"show route {p['leak']} all")) for p in PS}
    wrong = {n: s for n, s in leaks.items() if len(s) != 1}
    t.rec("O2.leak-refused", "PASS" if not wrong else "FAIL", f"{ctx.node}: each leaked network has one source, its owner ({[proto_name(p) for p in PS]}): {leaks}")


# ------------------------------------------------------------------ the client
def c_fixture(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    lease, secs = L.lease_retry(NIC, rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS)
    c.lease = lease
    c.configure(lease)
    ctx.data["lease"] = lease
    t.rec("O.lease", "PASS" if lease.router == [VIP] else "FAIL", f"the LAN client got {lease.ip}, router {lease.router} (the VIP {VIP}) after {secs:.0f} s")
    if not L.sh("command -v bird")[1].strip():
        rc, out = L.sh("pacman -S --needed --noconfirm bird", timeout=300)
        if rc:
            t.rec("fixture.bird", "ERROR", f"bird is not installed on cli1 and pacman failed: {out[-160:]}")
            ctx.broken = True
            return
    for cmd in M.setup_commands(PS, NIC, 24, VIP, parent_ns=NS):
        rc, out = L.sh(cmd)
        if rc:
            t.rec("fixture.build", "ERROR", f"{cmd}: {out[-160:]}")
            ctx.broken = True
            return
    for cmd in M.client_route_commands(PS, lease.ip, VIP):
        L.sh(cmd)
    duts = [(n, a, rigcfg.BGP_ASN) for n, a in PEERS.items()]
    for p in PS:
        conf = f"/etc/bgppeer-{p['name']}.conf"
        with open(conf, "w") as fh:
            fh.write(M.peer_conf(p, duts, log="stderr all"))
        ctl = f"/run/bgppeer-{p['name']}.ctl"
        L.sh(f"rm -f {ctl}")
        ok, out = L.systemd_run(f"rig-bgp-{p['name']}", f"bird -f -c {conf} -s {ctl}", ns=p["ns"], restart=True)
        t.rec(f"fixture.{p['name']}", "PASS" if ok else "ERROR", f"BIRD in {p['ns']}: {out[-120:]}")
        with open(f"/etc/bgp-echo-{p['name']}.py", "w") as fh:
            fh.write("import socketserver as s\nclass H(s.BaseRequestHandler):\n    def handle(self):\n        self.request.sendall(self.request.recv(4096))\n"
                     f"s.ThreadingTCPServer.allow_reuse_address = True\ns.ThreadingTCPServer(('0.0.0.0', {ECHO_PORT}), H).serve_forever()\n")
        ok, out = L.systemd_run(f"rig-bgp-echo-{p['name']}", f"python3 /etc/bgp-echo-{p['name']}.py", ns=p["far_ns"], restart=True)
        t.rec(f"fixture.echo.{p['name']}", "PASS" if ok else "FAIL", f"TCP echo on {p['far_host']}:{ECHO_PORT} in {p['far_ns']}")


def peer_birdc(p, cmd):
    return L.sh(f"ip netns exec {p['ns']} birdc -s /run/bgppeer-{p['name']}.ctl {cmd}")[1]


def c_paths(ctx):
    t = ctx.t
    want = {"hosta": "Established", "hostb": "Established"}
    ok, secs = H.wait_until(lambda: all({k: v for k, v in states(peer_birdc(p, "show protocols")).items() if k in want} == want for p in PS), ESTABLISH_S)
    t.rec("O1.peers", "PASS" if ok else "FAIL", f"every peer has both of its sessions Established ({secs:.0f} s): {[(p['name'], states(peer_birdc(p, 'show protocols'))) for p in PS]}")
    for p in PS:
        routes = peer_birdc(p, f"show route {LAN_NET} all")
        lens, best = H.path_lengths(routes), H.best_path_peer(routes)
        longer = lens.get("hostb", 0) > lens.get("hosta", 99)
        t.rec(f"O4.{p['name']}", "PASS" if best == "hosta" and longer else "FAIL", f"{p['name']}: best path to {LAN_NET} is {best}; AS-path lengths {lens} (the standby's is longer, R-RTG-8)")


def far_wan(ctx, tid):
    t = ctx.t
    for p in PS:
        ok = L.ping_stats(L.COORD_HOST, 3, ns=p["far_ns"])[1] == 3 or (time.sleep(3) or L.ping_stats(L.COORD_HOST, 3, ns=p["far_ns"])[1] == 3)
        t.rec(f"{tid}.{p['name']}", "PASS" if ok else "FAIL", f"{p['far_host']} behind {p['name']} reaches {L.COORD_HOST} beyond the WAN through the BGP default and the pair's NAT")
        if not ok:
            H.show(f"o.diag.{tid}.{p['name']}", [f"ip -n {p['ns']} route show default", f"ip netns exec {p['ns']} birdc -s /run/bgppeer-{p['name']}.ctl show route 0.0.0.0/0 all"])


def c_default(ctx):
    t = ctx.t
    import bgpfix as F
    for p in PS:
        ok, secs = H.wait_until(lambda p=p: F.kernel_default(L.sh(f"ip -n {p['ns']} route show default")[1]) == (VIP, "bird"), 30)
        gw, proto = F.kernel_default(L.sh(f"ip -n {p['ns']} route show default")[1])
        t.rec(f"O8.default.{p['name']}", "PASS" if ok else "FAIL", f"{p['name']}'s default route: via {gw}, proto {proto} after {secs:.0f} s (want via the VIP {VIP}, from BGP)")
    far_wan(ctx, "O8.far-wan")


def c_traffic(ctx):
    t = ctx.t
    for p in PS:
        t.run(f"O3.ping.{p['name']}", lambda h=p["far_host"]: (H.ping_ok(h), f"ping {h} from the LAN client through the VIP"))
        t.run(f"O3.echo.{p['name']}", lambda h=p["far_host"]: (H.echo_ok(h), f"TCP echo to {h}:{ECHO_PORT}"))


# ------------------------------------------------------------------ O6: the firewall
def d_fw(ctx):
    t = ctx.t
    chain = L.sh("nft list chain inet dmz input")[1]
    ok, detail = judge_179(chain, [p["addr"] for p in PS])
    t.rec("O6.input-179", "PASS" if ok else "FAIL", f"{ctx.node}: {detail}")
    if not ok:
        H.show("o.diag.o6", ["nft list chain inet dmz input"], lines=60)


def c_fw(ctx):
    """The LAN client (its lease address is no peer) must not reach tcp 179 of either node."""
    t = ctx.t
    for node, addr in PEERS.items():
        py = "import socket;s=socket.socket();s.settimeout(3)\ntry:\n s.connect((%r,179));print('open')\nexcept Exception:\n print('closed')" % addr
        out = L.sh(f"python3 -c \"{py}\"", ns=NS, timeout=15)[1]
        t.rec(f"O6.client.{node}", "PASS" if "closed" in out else "FAIL", f"a LAN host that is no peer: tcp 179 to {node} ({addr}) -> {out.strip()[-20:]}")


# ------------------------------------------------------------------ O7: one peer leaves and returns
DOWN = PS[1]


def sources_now():
    return {p["far_net"]: route_sources(H.birdc(f"show route {p['far_net']} all")) for p in PS}


def d_down(ctx):
    t = ctx.t
    ok, secs = H.wait_until(lambda: judge_withdrawn(sources_now(), states(H.birdc("show protocols")), DOWN)[0], 90)
    good, detail = judge_withdrawn(sources_now(), states(H.birdc("show protocols")), DOWN)
    t.rec("O7.withdrawn", "PASS" if good else "FAIL", f"{ctx.node}: {detail} after {secs:.0f} s")
    if not good:
        H.show("o.diag.o7", ["birdc show protocols", "birdc show route"], lines=40)
    before = ctx.data.get("since0") or {}
    now = sinces(H.birdc("show protocols"))
    changed = {k: (before.get(k), now.get(k)) for k in before if k != proto_name(DOWN) and before.get(k) != now.get(k)}
    t.rec("O7.others-kept", "PASS" if before and not changed else "FAIL", f"{ctx.node}: the other peers' sessions did not reset, changed: {changed or 'none'}")


def c_down(ctx):
    L.sh(f"systemctl stop rig-bgp-{DOWN['name']}.service")
    ctx.t.rec("O7.stop", "PASS", f"BIRD of {DOWN['name']} ({DOWN['addr']}) stopped")
    time.sleep(5)


def d_up(ctx):
    t = ctx.t
    ok, secs = H.wait_until(lambda: judge_sessions(states(H.birdc("show protocols")))[0] and judge_leaks(sources_now())[0], ESTABLISH_S + 30)
    t.rec("O7.back", "PASS" if ok else "FAIL", f"{ctx.node}: all {len(PS)} sessions Established and each far network from its owner only after {secs:.0f} s")
    if not ok:
        H.show("o.diag.o7b", ["birdc show protocols", "birdc show route"], lines=40)
    ctx.data["since0"] = sinces(H.birdc("show protocols"))


def c_up(ctx):
    ok, out = L.systemd_run(f"rig-bgp-{DOWN['name']}", f"bird -f -c /etc/bgppeer-{DOWN['name']}.conf -s /run/bgppeer-{DOWN['name']}.ctl", ns=DOWN["ns"], restart=True)
    ctx.t.rec("O7.start", "PASS" if ok else "FAIL", f"BIRD of {DOWN['name']} started again: {out[-100:]}")
    time.sleep(5)


# ------------------------------------------------------------------ O5: a role change keeps every session
def o_failover(ctx):
    """hosta (MASTER) stops keepalived; hostb must become MASTER; no session of either node resets. The client and hostb confirm in c_after."""
    t = ctx.t
    if ctx.node == "hosta":
        L.sh("systemctl stop keepalived")
        t.rec("O5.stop", "PASS", "keepalived stopped on hosta")
    else:
        st = B.wait_state(ctx.dut, "MASTER", 60)
        t.rec("O5.master", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} after keepalived stopped on hosta")
    time.sleep(20)
    d_since(ctx, "O5.since")


def d_since(ctx, tid):
    t = ctx.t
    before = ctx.data.get("since0") or {}
    now = sinces(H.birdc("show protocols"))
    same = {k: (before.get(k), now.get(k)) for k in before if before.get(k) != now.get(k)}
    t.rec(tid, "PASS" if before and not same else "FAIL", f"{ctx.node}: no BGP session reset, changed (before, after): {same or 'none'}")


def o_failback(ctx):
    t = ctx.t
    if ctx.node == "hosta":
        L.sh("systemctl start keepalived")
        st = B.wait_state(ctx.dut, "MASTER", 90)
        t.rec("O5.back", "PASS" if st == "MASTER" else "FAIL", f"hosta is {st} again after keepalived started")
    time.sleep(20)
    d_since(ctx, "O5.since-back")


def c_after(ctx):
    time.sleep(12)
    c_traffic(ctx)
    far_wan(ctx, "O8.far-wan.after")


def o_end(ctx):
    L.sh("systemctl start keepalived")


def blocks():
    return [Block("apply", {"hosta": o_apply, "hostb": o_apply, "cli1": c_fixture, "cliw": lambda ctx: None}, timeout=2400),
            Block("sessions", {"hosta": d_sessions, "hostb": d_sessions, "cli1": c_paths}, timeout=400),
            Block("traffic", {"cli1": c_traffic}, timeout=300),
            Block("default", {"cli1": c_default}, timeout=300),
            Block("firewall", {"hosta": d_fw, "hostb": d_fw, "cli1": c_fw}, timeout=200),
            Block("peerdown", {"hosta": d_down, "hostb": d_down, "cli1": c_down}, timeout=300),
            Block("peerup", {"hosta": d_up, "hostb": d_up, "cli1": c_up}, timeout=300),
            Block("failover", {"hosta": o_failover, "hostb": o_failover, "cli1": c_after}, timeout=300),
            Block("failback", {"hosta": o_failback, "hostb": o_failback, "cli1": c_after}, timeout=300),
            Block("final", {"hosta": o_end, "hostb": o_end}, timeout=120)]


def cleanup(node, t):
    """The DUTs roll back; cli1 removes the peers and gives ens19 back; cliw changed nothing."""
    if node in ("hosta", "hostb"):
        L.sh("systemctl start keepalived 2>/dev/null")
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli1":
        for p in PS:
            L.sh(f"systemctl stop rig-bgp-{p['name']}.service rig-bgp-echo-{p['name']}.service 2>/dev/null")
        for cmd in M.teardown_commands(PS):
            L.sh(cmd)
        c = L.Client(node, t)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        t.skip("cleanup", "cliw changed nothing")
    return t.done()
