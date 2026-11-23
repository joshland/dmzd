#!/usr/bin/env python3
"""Phase L: link-local HA (Q-HA-9, Q-HA-10, R-SW-24; docs/dev/design/ha-linklocal.md step 7) on phase W's shared-ha fixture (SW0 to SW1 pair + client).
Ids are `L.<n>.*` (and `L.SW1.*` for the reused fixture checks). The pair is link-local like every pair (rigcfg.ha_ll, schema v2): the signed hello and
heartbeat on the HA link ens20 and the LAN ens19, next to keepalived's v4 transport on ens20.

    L1  each node shows an ll path up per interface with a peer address fe80:: (guard status JSON and `dmzctl ha status`)
    L2  `dmzctl ha pair --yes` on both (the guard stopped meanwhile, as documented): the same code on both, the pin written, paths report key pinned
    L3  after pinning, a hello from another key is refused: hostb takes a new pair key, hosta reports key mismatch and a SECURITY line; the key is put back
    L4  the v4 path on ens20 is cut (nft, IPv4 only): the guard still counts the peer alive through LL, hostb never takes the WAN (no active-active)
    L5  the LL path alone is cut (UDP 7946 over IPv6 on ens20 and ens19), v4 stays: the peer is still alive, no pivot
    L6  every path is cut (the node dies, as SW5): the standby takes over within the formula's limit (30 s); back, then 60 s without a pivot (no flapping)
    L8  after the pin the apply renders the WireGuard overlay over LL (wgha0, Q-HA-9 layers 2 and 3): the interface is up with its inner ULA /126, the peer's inner
        address answers ping (both roles: ::1 and ::2), the handshake is recent (< 180 s), the heartbeat paths are still up and pinned, and the second apply changes nothing
    L7  the HA interface has addr_gen_mode 0, accept_ra 0, forwarding 0 and IPv6 on (Q-CFG-4, automatic for linklocal)

Everything runs on both nodes at once (blocks are barriers), as in W. Block ids: sw0 fixture apply sw1 clients settle l1 l2 l2-settle l3 l3-settle l8-apply l8 l8-settle l4 l4-settle l5
l6-flow l6-hard l6-ready l6-back l7 final. `only L: l1 l7` (tests/rig/SUITE) restricts a run, after the setup blocks. Local rehearsal without a rig:
tests/test_rig_suite.py (PhaseL) runs the pure judges and the wiring.
"""
import os
import re
import time

import rigcfg
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = W.PARTNERS
HA_IF = "ens20"
LL_IFACES = ("ens20", "ens19")          # ha.interface and ha.link.heartbeat_interfaces (rigcfg.ha_ll)
LL_PORT = 7946                          # ll.DefaultPort
PIN_FILE = "/var/lib/dmz/ha/peer.json"
KEY_FILE = "/var/lib/dmz/ha/pair.key"
HARD_LIMIT = 30.0                       # as phase W (SW5)
GUARD = W.GUARD


# ------------------------------------------------------------------ pure judges (tests/test_rig_suite.py PhaseL)
def ll_paths(doc):
    """{interface: path} of the guard status JSON's ll_paths; {} for a v4 pair."""
    return {p.get("interface"): p for p in (doc or {}).get("ll_paths") or [] if isinstance(p, dict)}


def paths_up(doc, ifaces=LL_IFACES):
    """(ok, detail): every wanted interface has an ll path that is up with a peer address in fe80::/10."""
    got = ll_paths(doc)
    bad = []
    for i in ifaces:
        p = got.get(i)
        if not p:
            bad.append(f"{i}: no path")
        elif not p.get("up"):
            bad.append(f"{i}: down ({p.get('reason')})")
        elif not str(p.get("peer_ll") or "").lower().startswith("fe80:"):
            bad.append(f"{i}: peer address {p.get('peer_ll')!r} is not fe80::")
    return not bad, "; ".join(bad) or ", ".join(f"{i} up peer {got[i]['peer_ll']} key {got[i].get('pin')}" for i in ifaces)


def paths_pin(doc, want, ifaces=LL_IFACES):
    """True when every wanted path reports key state `want` (unpinned | pinned | mismatch | silent)."""
    got = ll_paths(doc)
    return all(got.get(i, {}).get("pin") == want for i in ifaces)


def peer_alive(doc):
    """The guard counts the peer alive when the peer answered over v4 (state, ping) or any ll path is up (R-SW-24)."""
    doc = doc or {}
    peer = doc.get("peer") or {}
    return bool(peer.get("state")) or bool(peer.get("ha_ping")) or any(p.get("up") for p in ll_paths(doc).values())


def code_of(out):
    m = re.search(r"^code\s+(\d{3}) (\d{3})\s*$", out or "", re.M)   # printed as "375 350"
    return m.group(1) + " " + m.group(2) if m else None


def sysctl_ok(vals):
    """vals = {key: str}: the automatic sysctls of the linklocal HA link (internal/model/resolve.go)."""
    want = {"disable_ipv6": "0", "accept_ra": "0", "forwarding": "0", "addr_gen_mode": "0"}
    bad = {k: vals.get(k) for k, v in want.items() if vals.get(k) != v}
    return not bad, bad


# ------------------------------------------------------------------ nft cuts (the nodes' own table, in front of the firewall)
def cut_table(name, rule):
    return f"""table inet {name} {{
    chain i {{
        type filter hook input priority -500; policy accept;
        {rule.replace('DIR', 'iifname')}
    }}
    chain o {{
        type filter hook output priority -500; policy accept;
        {rule.replace('DIR', 'oifname')}
    }}
}}
"""


V4_CUT = cut_table("rigl4", f'meta nfproto ipv4 DIR "{HA_IF}" drop')
LL_CUT = cut_table("rigl5", f'meta nfproto ipv6 udp dport {LL_PORT} DIR {{ "ens20", "ens19" }} drop')


def cut(text):
    L.sh(["nft", "-f", "-"], input=text)


def uncut(table):
    L.sh(f"nft delete table inet {table} 2>/dev/null")


def heal():
    for t in ("rigl4", "rigl5"):
        uncut(t)
    W.heal()
    L.sh(f"mv -f {KEY_FILE}.rig {KEY_FILE} 2>/dev/null")


def guard_restart():
    L.sh(f"systemctl restart {GUARD}.service")


def doc():
    return W.guard_doc()


def wait_doc(fn, timeout, step=2.0):
    return W.wait_for(lambda: fn(doc()), timeout, step)


def log_since(t0, pat):
    rc, out = L.sh(f"journalctl -u {GUARD}.service --no-pager -o cat --since @{int(t0)}")
    return [ln for ln in out.splitlines() if pat in ln]


# ------------------------------------------------------------------ setup: phase W's, with the linklocal config
def l_apply(ctx):
    """d_apply of phase W with rigcfg.ha_ll: the pair key and sync key files, the apply, the idempotent second apply."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        W.fail_gate(ctx, f"dut.prepare failed on {ctx.node}")
        return
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(W.SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    L.sh(f"rm -f {PIN_FILE} {KEY_FILE} {KEY_FILE}.rig")                 # an unpaired start
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    W.kv_put(ctx, f"w.mac.{ctx.node}", macs["ens18"])
    cfg = rigcfg.ha_ll(ctx.node, macs, takeback=W.MANUAL)
    rc, out = d.apply(cfg, "apply")
    if rc:
        W.fail_gate(ctx, f"the apply failed on {ctx.node}")
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    if not (m and m.group(1) == "0"):
        print(f"--- second apply on {ctx.node}, rc={rc}:\n{out[-3000:]}", flush=True)     # which change repeats (run 96 hid it)
    t.rec("L.apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def l_settle(label):
    return W.settle(label, manual=True)


# ------------------------------------------------------------------ L1 and L7
def l1(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    ok, secs = wait_doc(lambda x: paths_up(x)[0], 90)
    _, detail = paths_up(doc())
    t.rec("L1.paths", "PASS" if ok else "FAIL", f"{me}: ll paths {list(LL_IFACES)} after {secs:.0f}s: {detail}")
    if not ok:     # run 98: ens19 had no link-local address; record why, on both nodes
        for i in LL_IFACES:
            for c in (f"sysctl net.ipv6.conf.{i}", f"ip -6 addr show dev {i}", f"ip -d link show {i}", f"networkctl status {i} --no-pager"):
                print(f"--- {me} {c}:\n{L.sh(c)[1][-1500:]}", flush=True)
        print(f"--- {me} 90-dmz.conf heartbeat lines:\n{L.sh('grep -n -E "ens19|ens20" /etc/sysctl.d/90-dmz.conf')[1]}", flush=True)
    txt = d.dmzctl(["ha", "status"])[1]
    lines = [ln for ln in txt.splitlines() if "ll path" in ln]
    good = all(any(f"ll path    {i} up, peer fe80:" in ln for ln in lines) for i in LL_IFACES)
    t.rec("L1.status-text", "PASS" if good else "FAIL", f"`dmzctl ha status` lines: {lines}")
    t.rec("L1.unpinned", "PASS" if paths_pin(doc(), "unpinned") else "FAIL",
          f"before pairing the paths report key unpinned: {[(i, p.get('pin')) for i, p in ll_paths(doc()).items()]}")


def l7(ctx):
    t, me = ctx.t, ctx.node
    vals = {k: L.sh(f"cat /proc/sys/net/ipv6/conf/{HA_IF}/{k}")[1].strip() for k in ("disable_ipv6", "accept_ra", "forwarding", "addr_gen_mode")}
    ok, bad = sysctl_ok(vals)
    t.rec("L7.sysctl", "PASS" if ok else "FAIL", f"{me} {HA_IF}: {vals} (want disable_ipv6 0, accept_ra 0, forwarding 0, addr_gen_mode 0; off: {bad})")
    ll = L.sh(f"ip -6 -o addr show dev {HA_IF} scope link")[1]
    t.rec("L7.ll-address", "PASS" if "fe80:" in ll else "FAIL", f"{HA_IF} has a link-local address: {ll.strip()[:100]!r}")


# ------------------------------------------------------------------ L8: the overlay
OVL_IF = "wgha0"
HS_MAX = 180
OVL_PORT = 51910
UNDERLAY = "ens20"                                                       # the HA link on the rig


def inner_peer(addr_out):
    """The peer's inner address from `ip -6 -o addr show dev wgha0` output: the same /126 with the last group 1 and 2 swapped ("" when none)."""
    m = re.search(r"inet6 (fd[0-9a-f:]*:)([12])/126", addr_out)
    return m.group(1) + ("2" if m.group(2) == "1" else "1") if m else ""


def handshake_age(wg_out, now):
    """Seconds since the latest handshake of `wg show <if> latest-handshakes` (one `<pubkey>\\t<epoch>` line); None when there is none or it is 0."""
    for ln in wg_out.splitlines():
        f = ln.split()
        if len(f) == 2 and f[1].isdigit() and int(f[1]) > 0:
            return now - int(f[1])
    return None


def l8_apply(ctx):
    """The overlay needs an apply after the pin: the apply attaches the pin and the peer's LL address (docs/dev/design/ha-linklocal.md step 6)."""
    t, d = ctx.t, ctx.dut
    cfg = rigcfg.ha_ll(ctx.node, ctx.data["macs"], takeback=W.MANUAL)
    rc, out = d.apply(cfg, "apply")
    t.rec("L8.apply", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: apply after the pin rc={rc}")
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("L8.second-apply", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def l8(ctx):
    t, me = ctx.t, ctx.node
    for _ in range(8):                                                  # networkd creates the netdev asynchronously after `networkctl reload`
        addr = L.sh(f"ip -6 -o addr show dev {OVL_IF}")[1]
        peer = inner_peer(addr)
        if peer:
            break
        time.sleep(2)
    t.rec("L8.up", "PASS" if peer else "FAIL", f"{me} {OVL_IF} has an inner ULA /126: {addr.strip()[:120]!r}")
    if not peer:
        diag = ("ls -l /etc/systemd/network | grep wgha; for f in /etc/systemd/network/*-dmz-wgha.*; do echo \"== $f\"; sed 's/^PrivateKey=.*/PrivateKey=<redacted>/' $f; done; "
                f"networkctl status {OVL_IF} --no-pager; journalctl -u systemd-networkd -n 30 --no-pager; ls -ld /etc/dmz /etc/dmz/ha; ls -l /etc/dmz/ha; cat {PIN_FILE}")
        print(f"--- {me} diagnostics:\n{L.sh(diag, timeout=60)[1][-4000:]}", flush=True)
        print(f"--- {me} networkctl {OVL_IF}:\n{L.sh(f'networkctl status {OVL_IF} --no-pager; wg show {OVL_IF}')[1][-1500:]}", flush=True)
        return
    for _ in range(12):                                                 # the keepalive (5 s) opens the tunnel; allow a minute
        rc, out = L.sh(f"ping -6 -c 2 -W 2 {peer}", timeout=20)
        if rc == 0:
            break
        time.sleep(5)
    t.rec("L8.ping", "PASS" if rc == 0 else "FAIL", f"{me}: ping {peer} over the overlay rc={rc}: {out.strip()[-120:]!r}")
    age = handshake_age(L.sh(f"wg show {OVL_IF} latest-handshakes")[1], int(time.time()))
    t.rec("L8.handshake", "PASS" if age is not None and age < HS_MAX else "FAIL", f"{me}: latest handshake {age} s ago (limit {HS_MAX})")
    if rc != 0 or age is None or age >= HS_MAX:                         # what the handshake needs: the endpoint, the rule, the socket, the link-local address
        diag = (f"wg show {OVL_IF}; ip -6 addr show dev {UNDERLAY}; nft list ruleset | grep -n {OVL_PORT}; ss -ulpn | grep {OVL_PORT}; "
                f"networkctl status {OVL_IF} --no-pager; journalctl -u systemd-networkd -n 30 --no-pager; "
                "for f in /etc/systemd/network/*-dmz-wgha.*; do echo \"== $f\"; sed 's/^PrivateKey=.*/PrivateKey=<redacted>/' $f; done; "
                f"cat {PIN_FILE}; ip -6 route show table all | grep -E 'fe80|{OVL_IF}'")
        print(f"--- {me} overlay handshake diagnostics:\n{L.sh(diag, timeout=60)[1][-5000:]}", flush=True)
    t.rec("L8.native", "PASS" if paths_up(doc())[0] and paths_pin(doc(), "pinned") else "FAIL",
          f"{me}: the native ll paths stay up and pinned beside the overlay: {paths_up(doc())[1]}")


# ------------------------------------------------------------------ L2: pair
def l2(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    L.sh(f"rm -f {PIN_FILE}")
    L.sh(f"systemctl stop {GUARD}.service")                              # the pair socket is the heartbeat's (dmzctl ha pair --help)
    rc, out = d.dmzctl(["ha", "pair", "--yes", "--timeout", "90"], timeout=150)
    code = code_of(out)
    print(f"--- ha pair on {me}: rc={rc}\n{out}", flush=True)
    W.kv_put(ctx, f"l.l2.code.{me}", code or "")
    peer = W.other(me)
    theirs = W.kv_get(ctx, f"l.l2.code.{peer}", 150)
    pin = L.sh(f"cat {PIN_FILE} 2>/dev/null")[1]
    guard_restart()
    t.rec("L2.pair", "PASS" if rc == 0 and code else "FAIL", f"{me}: ha pair --yes rc={rc}, code {code}: {out[-200:]!r}")
    t.rec("L2.same-code", "PASS" if code and code == theirs else "FAIL", f"{me} code {code}, {peer} code {theirs} (must be equal)")
    mode = oct(os.stat(PIN_FILE).st_mode & 0o777) if pin else None
    t.rec("L2.pin-file", "PASS" if '"peer"' in pin and mode == "0o600" else "FAIL", f"{PIN_FILE} on {me}: mode {mode}, {pin[:120]!r}")
    ok, secs = wait_doc(lambda x: paths_up(x)[0] and paths_pin(x, "pinned"), 90)
    t.rec("L2.pinned", "PASS" if ok else "FAIL", f"{me}: the paths report key pinned after {secs:.0f}s: {[(i, p.get('up'), p.get('pin')) for i, p in ll_paths(doc()).items()]}")


# ------------------------------------------------------------------ L3: a hello from another key
def l3_hostb(ctx):
    """hostb advertises a key hosta has not pinned: its pair key is replaced (the old one kept), hosta must refuse; then the key goes back."""
    t = ctx.t
    L.sh(f"systemctl stop {GUARD}.service; cp -p {KEY_FILE} {KEY_FILE}.rig; rm -f {KEY_FILE}")
    rc, out = ctx.dut.dmzctl(["ha", "pair", "--show-key"])          # makes a new key (and prints it)
    guard_restart()
    W.kv_put(ctx, "l.l3.swapped", {"t": time.time(), "key": out.strip().splitlines()[-1] if out.strip() else ""})
    W.kv_get(ctx, "l.l3.seen", 240)
    L.sh(f"systemctl stop {GUARD}.service; mv -f {KEY_FILE}.rig {KEY_FILE}")
    guard_restart()
    t.rec("L3.swap", "PASS" if rc == 0 else "FAIL", f"hostb ran with another pair key for the check (--show-key rc={rc}: {out.strip()[-60:]!r}); the old key is back")


def l3_hosta(ctx):
    t = ctx.t
    sw = W.kv_get(ctx, "l.l3.swapped", 240)
    t0 = (sw or {}).get("t") or time.time()
    ok, secs = wait_doc(lambda x: paths_pin(x, "mismatch", ifaces=(HA_IF,)), 90)
    got = {i: (p.get("up"), p.get("pin"), p.get("reason")) for i, p in ll_paths(doc()).items()}
    sec = log_since(t0, "SECURITY:")
    t.rec("L3.refused", "PASS" if ok else "FAIL", f"hosta after {secs:.0f}s: ll paths {got} (want {HA_IF} key mismatch)")
    t.rec("L3.refused-down", "PASS" if not ll_paths(doc()).get(HA_IF, {}).get("up") else "FAIL",
          f"the path of the wrong key is not up (up={ll_paths(doc()).get(HA_IF, {}).get('up')}); it must not count as the peer")
    t.rec("L3.security-log", "PASS" if sec else "FAIL", f"the guard logged SECURITY: {len(sec)} line(s): {sec[:1]}")
    W.kv_put(ctx, "l.l3.seen", True)


def l3_after(ctx):
    t = ctx.t
    ok, secs = wait_doc(lambda x: paths_up(x)[0] and paths_pin(x, "pinned"), 120)
    t.rec("L3.restored", "PASS" if ok else "FAIL", f"{ctx.node}: the paths are up and pinned again after {secs:.0f}s: {paths_up(doc())[1]}")


# ------------------------------------------------------------------ L4 and L5: one path of two
def one_path(ctx, tid, table, text, expect_down, why, secs=40):
    """Cut one transport on both nodes: the peer stays counted alive over the other, hostb never takes the WAN, hosta never loses it."""
    t, me = ctx.t, ctx.node
    peer_ha = L.ip_of(W.other(me), "ens20")
    print(f"--- ha status on {me} before the {tid} cut:\n{W.ha_facts()['text']}", flush=True)
    w = W.Watch().start()
    samples = []
    try:
        cut(text)
        time.sleep(3)
        v4 = L.ping_stats(peer_ha, 2, wait=1)[1]
        if tid == "L4":
            t.rec("L4.v4-cut", "PASS" if v4 == 0 else "FAIL", f"{me} reaches {peer_ha} over v4 on {HA_IF}: {v4}/2 (want 0: the cut works)")
        t0 = time.time()
        while time.time() - t0 < secs:
            d = doc()
            samples.append((round(time.time() - t0), peer_alive(d), sorted(i for i, p in ll_paths(d).items() if p.get("up")), W.lan_vip()))
            time.sleep(5)
        d = doc()
        up = {i: bool(p.get("up")) for i, p in ll_paths(d).items()}
        down_ok = (not any(up.get(i) for i in LL_IFACES)) if expect_down else all(up.get(i) for i in LL_IFACES)
        t.rec(f"{tid}.alive", "PASS" if all(s[1] for s in samples) else "FAIL", f"{me}: {why}: peer counted alive in {sum(s[1] for s in samples)}/{len(samples)} samples; samples {samples[::2]}")
        t.rec(f"{tid}.paths", "PASS" if down_ok else "FAIL", f"{me}: ll paths {up} (want {'all down' if expect_down else 'all up'})")
        print(f"--- ha status on {me} ({tid}):\n{W.ha_facts()['text']}", flush=True)
    finally:
        uncut(table)
        w.stop()
    f = W.ha_facts()
    if me == "hosta":
        t.rec(f"{tid}.holder", "PASS" if w.always and w.falls == 0 and f["state"] == "MASTER" else "FAIL",
              f"hosta kept {W.WAN} through the cut (always {w.always}, left {w.falls}x), state {f['state']}")
    else:
        t.rec(f"{tid}.no-split-brain", "PASS" if w.never and not any(s[3] for s in samples) and f["state"] in ("BACKUP", "FAULT") else "FAIL",
              # FAULT is keepalived's state while its own transport (IPv4 on the HA link) is cut: not master, so no split brain (run 102); it must be BACKUP again after (post.settled)
              f"hostb never created {W.WAN} nor held the LAN VIP during the cut (never {w.never}, appeared {w.rises}x), state {f['state']}")
    ok, secs = wait_doc(lambda x: paths_up(x)[0], 90)
    t.rec(f"{tid}.restored", "PASS" if ok else "FAIL", f"{me}: both paths back after {secs:.0f}s: {paths_up(doc())[1]}")


def l4(ctx):
    one_path(ctx, "L4", "rigl4", V4_CUT, False, "v4 cut, LL up")


def l5(ctx):
    one_path(ctx, "L5", "rigl5", LL_CUT, True, "LL cut, v4 up")


# ------------------------------------------------------------------ L6: everything cut
def l6_flap(ctx):
    """After the node is back and settled: 60 s with no pivot and no state change."""
    t, me = ctx.t, ctx.node
    n0, st0 = len(W.pivot_lines()), W.ha_facts()["state"]
    w = W.Watch().start()
    time.sleep(60)
    w.stop()
    n1, st1 = len(W.pivot_lines()), W.ha_facts()["state"]
    t.rec("L6.no-flap", "PASS" if n1 == n0 and st1 == st0 and w.rises == 0 and w.falls == 0 else "FAIL",
          f"{me}: 60 s after the settle: pivots {n0}->{n1}, state {st0}->{st1}, {W.WAN} appeared {w.rises}x left {w.falls}x")
    ok, secs = wait_doc(lambda x: paths_up(x)[0] and paths_pin(x, "pinned"), 60)
    t.rec("L6.paths", "PASS" if ok else "FAIL", f"{me}: ll paths up and pinned: {paths_up(doc())[1]}")


def d_end(ctx):
    heal()
    f = W.ha_facts()
    print(f"--- ha status on {ctx.node}:\n{f['text']}", flush=True)
    ctx.t.rec("final.state", "PASS" if W.svc(GUARD) and W.svc("keepalived") else "FAIL", f"{ctx.node}: {GUARD} and keepalived active, state {f['state']}")


def blocks():
    def G(name, funcs, timeout=300):
        return Block(name, {k: W.gated(name, f) for k, f in funcs.items()}, timeout)

    s6_start, s6_check = W.stats_flow("flow6", "L6")
    return [
        Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
        G("fixture", {"cliw": W.w_fixture}, 300),
        G("apply", {"dut": l_apply, "cliw": W.w_prep}, 1500),
        G("sw1", {"dut": W.d_sw1, "cliw": W.w_sw1}, 600),
        G("clients", {"cli1": W.c_clients}, 420),
        G("settle", {"dut": l_settle("L.pre")}, 420),
        G("l1", {"dut": l1}, 180),
        G("l7", {"dut": l7}, 60),
        G("l2", {"dut": l2}, 420),
        G("l2-settle", {"dut": l_settle("L2.post")}, 420),
        G("l3", {"hostb": l3_hostb, "hosta": l3_hosta}, 600),
        G("l3-after", {"dut": l3_after}, 240),
        G("l3-settle", {"dut": l_settle("L3.post")}, 420),
        G("l8-apply", {"dut": l8_apply}, 900),
        G("l8", {"dut": l8}, 240),
        G("l8-settle", {"dut": l_settle("L8.post")}, 420),
        G("l4", {"dut": l4}, 240),
        G("l4-settle", {"dut": l_settle("L4.post")}, 420),     # run 100: L5 started while hostb still held the WAN from the L4 split
        G("l5", {"dut": l5}, 240),
        G("l5-settle", {"dut": l_settle("L5.post")}, 420),
        # L6: every path cut = the node dies (as SW5); the limit is the formula's
        G("l6-flow", {"cli1": s6_start}, 120),
        G("l6-hard", {"dut": W.hard_round("L6.hard", HARD_LIMIT), "cli1": W.hard_round("L6.hard", HARD_LIMIT), "cliw": W.hard_round("L6.hard", HARD_LIMIT)}, 300),
        G("l6-ready", {"hosta": W.ready_wait("hosta")}, 300),
        G("l6-settle", {"dut": l_settle("L6.post")}, 420),
        G("l6-flowcheck", {"cli1": s6_check}, 120),
        G("l6-flap", {"dut": l6_flap}, 180),
        G("final", {"dut": d_end}, 120),
    ]
