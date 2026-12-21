#!/usr/bin/env python3
"""Phase S: soak and torture (docs/ci/TESTING.md tier 5) on an HA pair, in either mode. Ids are `S.<id>`.

SUITE options (tests/rig/SUITE or the dispatch input):
    stress: shared|vip      shared-ha (phase W's fixture, one WAN MAC and lease) or vip-ha (phase B's pair with the WAN VIP); default shared
    minutes: N              length of the load window, default 120
    failovers: on|off       alternate a soft and a hard failover every 15 minutes under load (the first after 10); default off
    torture: on|off         heavy load (15000 held connections, 150 short connections a second, iperf3 windows every 30 minutes); default off (soak load)
  Torture extras (docs/ci/TESTING.md tier 5 items 2 to 5; tests/rig/torture.py has the pure parts, all default off; run them just before the final soak, stage 7b
  of docs/ci/RIG-CAMPAIGN-2026-11.md, with `minutes: 60` or more):
    holders: N              held connections, 0 = the load profile's own (20 soak, 15000 torture); 50000 is the TESTING.md figure. Above 26000 the load source gets
                            ip_local_port_range 1024-65535, the sink's listen backlog is raised, the DUT's nf_conntrack_max is raised to fit, and the load process
                            gets RLIMIT_NOFILE 1048576
    applies: on|off         ten dmzctl applies under load on both nodes (forward add/remove, DHCP reservation, VLAN link add/remove): S.applies.rc, .hold (no held
                            connection lost inside an apply window), .dip (probe outage near an apply under 5 s). Hold and dip need the probe, so they are judged on cli1
    abuse: on|off           SYN flood, then UDP and ICMP fragment floods from cliw (hping3; SKIP when it is not installed) at the WAN address: S.abuse.counters (drop_log
                            and the per-source ICMP meters moved), .lan (cli1 pings the LAN address), .mgmt (ens18 reachable), .noflip (no role change), .cpu (recorded),
                            .conntrack (back to its baseline)
    flapstorm: on|off       the standby's HA link flapped, its keepalived and guard restarted and (vip) the standby bounced, for `flapminutes` (default 10) minutes:
                            S.flapstorm.limit (R-HA-30), .damped (R-HA-25, AL-HA-25), .one-master, .rate-reset (`dmzctl ha rate-reset` restores service), .outage
  The extras run one after the other on a sequential timeline with the failovers (torture.plan); a task that does not fit into `minutes` is SKIPped with the reason.

The pair is configured as in W (SW0 to SW1, then the client) or as in B; then cliw serves (stress.py serve, iperf3 -s), cli1 loads through the pair's
NAT, and both DUTs sample dmzd and the service daemons into a CSV every 30 s. At the end stress.judge decides RSS and fd growth, conntrack headroom
and HA flaps. Failure under load (R-HA, docs/ci/TESTING.md torture 4): the outage of the probe through every failover stays under the formula's limit,
and held connections survive (conntrackd).
"""
import json
import os
import re
import resource
import shutil
import subprocess
import threading
import time

import irttblocks as IB
import stress
import suite_b as B
import suite_w as W
import suite_n as N
import suitelib as L
import torture as T
from suitelib import Block

IRTT_CLIENTS = ["cli1", "cliw"]
PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
SOFT_LIMIT = 20.0            # seconds, as phase W (SW4)
HARD_LIMIT = 30.0            # as phase W (SW5)
FIRST_EVENT = 600
EVENT_EVERY = 900
SAMPLE_EVERY = 30
IRTT_DIR = "/var/tmp/s-irtt"
IRTT_MAX_OUTAGE_MS = 45000       # failovers on: the longest silence of the one voice stream over the whole window, any failover or takeback (the silence limit of phase F manual)
LOAD = {"soak": {"http": 200, "udp": 100, "holders": 20, "churn": 0},
        "torture": {"http": 400, "udp": 200, "holders": 15000, "churn": 150}}


def opts():
    x = T.parse_opts(L.suite_opt)
    return {"mode": L.suite_opt("stress", "shared"), "minutes": L.suite_opt("minutes", 120),
            "failovers": L.suite_opt("failovers", "off") == "on", "torture": L.suite_opt("torture", "off") == "on",
            "abuse": x["abuse"], "applies": x["applies"], "flapstorm": x["flapstorm"], "flapminutes": x["flapminutes"],
            "holders": x["holders"], "option_errors": x["errors"]}


def extras(o):
    return T.any_extra(o)


def holders_of(o, ld):
    return o["holders"] or ld["holders"]


def target(o):
    """Where cli1 sends its load: the fake ISP's service address behind the pair (shared) or cliw's own address through the pair's NAT (vip)."""
    return W.TARGET if o["mode"] == "shared" else L.COORD_HOST


def server_ns(o):
    return W.ISP_NS if o["mode"] == "shared" else None


def mod(o):
    return W if o["mode"] == "shared" else B


# ------------------------------------------------------------------ cliw
def s_serve(ctx):
    o = opts()
    ns = server_ns(o)
    for e in o["option_errors"]:
        ctx.t.rec("S.options", "FAIL", e)
    if o["holders"] > 20000:                                            # the hold server listens with backlog 4096: SYNs beyond somaxconn are dropped and retried
        L.sh("sysctl -w net.core.somaxconn=65535 net.ipv4.tcp_max_syn_backlog=65535", ns=ns)
    # one thread per connection: lift systemd's default task and fd limits (run 30: 5119 of 15000 holders opened, the sink refused the churn)
    ok1, out1 = L.systemd_run("rig-stress-srv", f"python3 {L.STATE}/bin/stress.py serve --bind 0.0.0.0", ns=ns,
                              props=("TasksMax=infinity", "LimitNOFILE=1048576"))
    ok2, out2 = (L.systemd_run("rig-stress-iperf", "iperf3 -s -p 5201", ns=ns) if ns else (True, "iperf3 -s already runs on cliw (coord-start)"))
    ctx.t.rec("S.serve", "PASS" if ok1 and ok2 else "FAIL", f"sink/hold servers {ok1}, iperf3 server {ok2} {out1[-80:]} {out2[-80:]}")
    if o["failovers"] and ns:                                           # vip: the coordinator's irtt server on cliw answers (suite.py coord-start); shared: one in the fake ISP's namespace
        IB.ns_server(ctx, "irtt.server.cliw", ns=ns)


def s_stop_serve(ctx):
    L.sh("systemctl stop rig-stress-srv.service rig-stress-iperf.service 2>/dev/null")
    IB.stop_units()


def abuse_target(o):
    return L.VIP_WAN if o["mode"] == "vip" else W.IP


def mgmt_ips():
    return [L.ip_of(n, "ens18") for n in ("hosta", "hostb")]


def cliw_abuse(ctx, o):
    """cliw: waits for the DUT driver's go, then SYN flood, pause, UDP and ICMP fragment floods at the WAN address (hping3), probing the DUTs' ens18 on tcp/22
    all along. The result goes to the coordinator for the DUTs to judge. A missing hping3 is a SKIP with the reason, never a failure."""
    secs = o["minutes"] * 60
    go = W.kv_get(ctx, "s.go.abuse", secs, poll=5)
    if not go:
        return
    hp = shutil.which("hping3")
    if not hp:
        W.kv_put(ctx, "s.abuse.cliw", json.dumps({"skip": "hping3 is not installed on cliw (tools/rig/provision.sh lists package hping)"}))
        return
    ns = server_ns(o)
    tgt = abuse_target(o)
    pre = ["ip", "netns", "exec", ns] if ns else []
    base = {ip: L.tcp_probe(ip, 22, timeout=2) for ip in mgmt_ips()}
    during = []
    stop = threading.Event()

    def probe():
        while not stop.wait(T.ABUSE_MGMT_PROBE_S):
            for ip in mgmt_ips():
                during.append(L.tcp_probe(ip, 22, timeout=2))

    threading.Thread(target=probe, daemon=True).start()
    rcs = {}
    for name, secs_, args in (("syn", T.ABUSE_SYN_S, ["-S", "-p", "44444", "-i", "u100"]),
                              ("pause", T.ABUSE_PAUSE_S, None),
                              ("frag-udp", T.ABUSE_FRAG_S // 2, ["-2", "-f", "-d", "1200", "-p", "5353", "-i", "u200"]),
                              ("frag-icmp", T.ABUSE_FRAG_S // 2, ["-1", "-f", "-d", "1200", "-i", "u200"])):
        if args is None:
            time.sleep(secs_)
            continue
        rc, out = L.sh(pre + ["timeout", str(secs_), hp] + args + [tgt], timeout=secs_ + 30)
        rcs[name] = rc                                                    # 124 is timeout(1) ending the flood on time: expected
        print(f"abuse {name}: rc={rc} {out[-120:]}", flush=True)
    stop.set()
    W.kv_put(ctx, "s.abuse.cliw", json.dumps({"rcs": rcs, "mgmt_base": base, "mgmt_during": during, "target": tgt}))


def cli_abuse(ctx, o):
    """cli1: after the go, ping the LAN address of the pair once a second for the length of the abuse window."""
    go = W.kv_get(ctx, "s.go.abuse", o["minutes"] * 60, poll=5)
    if not go:
        return
    sent = lost = 0
    end = time.time() + T.ABUSE_TOTAL_S
    while time.time() < end:
        rc, _ = L.sh(["ping", "-c", "1", "-W", "1", T.ABUSE_LAN_TARGET], ns=L.NETNS, timeout=5)
        sent += 1
        lost += 1 if rc else 0
        time.sleep(1)
    W.kv_put(ctx, "s.abuse.cli1", json.dumps({"sent": sent, "lost": lost}))


def s_cliw(ctx):
    o = opts()
    if o["abuse"]:
        threading.Thread(target=cliw_abuse, args=(ctx, o), daemon=True).start()
    time.sleep(o["minutes"] * 60 + 60)
    if o["mode"] == "shared":
        W.rec_arp_who(ctx, "S.final")


# ------------------------------------------------------------------ the DUTs
def ha_name(ctx):
    try:
        return B.ha_state(ctx.dut)[0] or ""
    except Exception:                                                   # noqa: BLE001
        return ""


def nft_size():
    return len(L.sh("nft list ruleset")[1])


def run_event(ctx, o, k, kind):
    m = mod(o)
    t = ctx.t
    t0 = time.time()
    if kind == "soft":
        m.soft_start(ctx)
        time.sleep(60)
        m.soft_end(ctx)
    else:
        (W.die if o["mode"] == "shared" else B.hard_start)(ctx)
        time.sleep(45)
        (W.revive if o["mode"] == "shared" else B.hard_end)(ctx)
    ctx.data.setdefault("events", []).append((t0, kind, ctx.node))
    print(f"event {k} {kind} on {ctx.node} at {t0:.0f}", flush=True)


def failover_step(ctx, o, k):
    """One soft (even k) or hard (odd k) failover, with the driver handshake through the coordinator, then the services check."""
    t = ctx.t
    kind = "soft" if k % 2 == 0 else "hard"
    key = f"s.ev.{k}"
    if ctx.node == "hosta":                                         # the driver: acts when it is the master, else tells hostb
        if ha_name(ctx) == "MASTER":
            run_event(ctx, o, k, kind)
        else:
            W.kv_put(ctx, key, kind)
    else:
        v = W.kv_get(ctx, key, 120, poll=5)
        if v:
            run_event(ctx, o, k, v)
    if o["mode"] == "shared":
        W.heal()
    time.sleep(30)
    up = {u: W.svc(u) for u in ("keepalived", W.GUARD)} if o["mode"] == "shared" else {"keepalived": W.svc("keepalived")}
    t.rec(f"S.event{k}.{kind}.services", "PASS" if all(up.values()) else "FAIL", f"{ctx.node} after the {kind} failover: {up}")


def prepare_dut(ctx, o):
    """holders: N and the extras: nf_conntrack_max must hold every held connection once through NAT (one entry each)."""
    ld = LOAD["torture" if o["torture"] else "soak"]
    h = holders_of(o, ld)
    want = T.conntrack_want(h, ld["churn"])
    cur = stress._read_int("/proc/sys/net/netfilter/nf_conntrack_max") or 0
    if cur < want:
        rc, out = L.sh(f"sysctl -w net.netfilter.nf_conntrack_max={want}")
        ctx.t.rec("S.conntrack-max", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: nf_conntrack_max {cur} -> {want} for {h} held connections: {out[-80:]}")


def go(ctx, name):
    """The extras' handshake: hosta says go, hostb waits for it (it may be late: the extras before this one took longer there)."""
    if ctx.node == "hosta":
        W.kv_put(ctx, f"s.go.{name}", f"{time.time():.0f}")
        return True
    return bool(W.kv_get(ctx, f"s.go.{name}", 900, poll=5))


def timeline(ctx, o, t0, secs):
    t = ctx.t
    tasks, dropped = T.plan(o, secs, o["failovers"], holders_of(o, LOAD["torture" if o["torture"] else "soak"]))
    for kind, why in dropped:
        t.rec(f"S.{kind}", "SKIP", f"{ctx.node}: {why}")
    print(f"torture timeline on {ctx.node}: {tasks}", flush=True)
    for at, kind, arg in tasks:
        time.sleep(max(0, t0 + at - time.time()))
        if kind == "failover":
            failover_step(ctx, o, arg)
            continue
        if not go(ctx, kind):
            t.rec(f"S.{kind}", "ERROR", f"{ctx.node}: the driver never said go")
            continue
        {"applies": do_applies, "abuse": do_abuse, "flapstorm": do_flapstorm}[kind](ctx, o)


# ------------------------------------------------------------------ applies (docs/ci/TESTING.md torture 3, R-APPLY hold ruleset)
def apply_one(ctx, kind, arg):
    """(rc, seconds) of one apply; rc 'skip' when the node cannot do it."""
    d = ctx.dut
    t0 = time.time()
    if kind == "fwd-add":
        rc, _ = d.dmzctl(["fw", "forward", "add", "--proto", "tcp", "--port", str(8500 + arg), "--to", B.RES, "--to-port", "80"])
    elif kind == "fwd-rm":
        rc, _ = d.dmzctl(["fw", "forward", "rm", "--proto", "tcp", "--port", str(8500 + arg)])
    elif kind == "dhcp":
        rc, _ = d.dmzctl(["dhcp", "reserve", "--host", f"torture{arg}", "--mac", f"02:00:00:cc:08:0{arg}", "--ip", f"192.168.17.{70 + arg}"])
    elif kind in ("vlan-add", "vlan-rm"):
        nic = "ens21"                                                    # the trunk NIC of the vip pair (rigcfg.VLAN_NIC); the sa rig may not have it
        if kind == "vlan-add" and L.sh(f"ip link show {nic}")[0] != 0:
            return "skip", 0.0

        def f(c):
            links = [x for x in c.get("links", []) if x.get("name") != "v10"]
            if kind == "vlan-add":
                if not any(x.get("name") == nic for x in links):
                    links.append({"name": nic, "kind": "ethernet", "match": {"mac": L.nic_mac(nic)}, "mtu": 1500})
                links.append({"name": "v10", "kind": "vlan", "parent": nic, "id": 10})
            c["links"] = links
        rc = 0 if d.mutate(f"S.apply.{kind}", f) is not None else 1
        if rc and kind == "vlan-add":   # report-134 (runs 1652, 1655): why networkd did not make v10 within the apply's 21 s
            L.diag_private(ctx.t, f"S.vlan-add.{ctx.node}", [f"networkctl status {nic} --no-pager", "networkctl status v10 --no-pager", "networkctl list --no-pager",
                                                            f"udevadm info /sys/class/net/{nic}", f"cat /etc/systemd/network/10-dmz-link-{nic}.link",
                                                            "journalctl -u systemd-networkd -u systemd-udevd --since -3min --no-pager | tail -n 60"])
    else:
        rc = 2
    return rc, time.time() - t0


def do_applies(ctx, o):
    t = ctx.t
    d = ctx.dut
    rows, windows = [], []
    for i, (kind, arg) in enumerate(T.apply_plan(T.APPLY_COUNT)):
        a = time.time()
        rc, secs = apply_one(ctx, kind, arg)
        windows.append((a, a + secs))
        rows.append((kind, rc, secs))
        print(f"apply {i} {kind} {arg}: rc={rc} {secs:.0f} s", flush=True)
        time.sleep(T.APPLY_GAP_S)
    W.kv_put(ctx, f"s.applies.{ctx.node}", json.dumps({"windows": windows}))
    t.rec("S.applies.ran", "PASS" if any(r[1] != "skip" for r in rows) else "SKIP", f"{ctx.node}: {[(k, rc, round(s)) for k, rc, s in rows]}")
    bad = [r for r in rows if r[1] not in (0, "skip")]
    t.rec(f"S.applies.rc.{ctx.node}", "PASS" if not bad else "FAIL", f"{ctx.node}: apply failures {[(r[0], r[1]) for r in bad]}")
    if ctx.data.get("base"):                                            # the pair's own config back, as a last apply
        rc, _ = d.apply(ctx.data["base"], "S.applies.restore")
        t.rec(f"S.applies.restore.{ctx.node}", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: the base config applied again, rc={rc}")


# ------------------------------------------------------------------ abuse (docs/ci/TESTING.md torture 5)
def proc_stat():
    try:
        with open("/proc/stat") as fh:
            return fh.readline()
    except OSError:
        return ""


def ha_history_changes():
    return N.role_changes(L.sh("cat /run/dmz/ha.history 2>/dev/null")[1])


def do_abuse(ctx, o):
    """Both DUTs: counters, conntrack, role changes and CPU around the flood window cliw and cli1 act in; the verdict is T.abuse_verdict."""
    t, me = ctx.t, ctx.node
    c0 = T.parse_counters(L.sh("nft list table inet dmz")[1])
    ct0 = stress._read_int("/proc/sys/net/netfilter/nf_conntrack_count") or 0
    rc0 = ha_history_changes()
    st0 = ha_name(ctx)
    cpus, hb_n, hb_fail = [], 0, 0
    prev = proc_stat()
    end = time.time() + T.ABUSE_TOTAL_S
    while time.time() < end:
        time.sleep(10)
        cur = proc_stat()
        if prev and cur:
            cpus.append(T.cpu_busy_pct(prev, cur))
        prev = cur
        hb_n += 1
        try:
            ctx.sy.put(f"s.abuse.hb.{me}", f"{time.time():.0f}")        # the management path (ens18) carries the coordinator traffic
        except OSError:
            hb_fail += 1
    c1 = T.parse_counters(L.sh("nft list table inet dmz")[1])
    ctn = ct0
    until = time.time() + T.ABUSE_SETTLE_S
    while time.time() < until:
        ctn = stress._read_int("/proc/sys/net/netfilter/nf_conntrack_count") or 0
        if T.ct_back(ct0, ctn):
            break
        time.sleep(10)
    cl = json.loads(W.kv_get(ctx, "s.abuse.cliw", 120, poll=5) or "{}")
    c1j = json.loads(W.kv_get(ctx, "s.abuse.cli1", 60, poll=5) or "{}")
    r = {"skip": cl.get("skip") or ("" if cl else "cliw reported nothing"), "delta": T.counter_delta(c0, c1), "lan_sent": c1j.get("sent", 0),
         "lan_lost": c1j.get("lost", 0), "mgmt_base": (cl.get("mgmt_base") or {}).get(L.ip_of(me, "ens18")), "mgmt_during": cl.get("mgmt_during") or [],
         "hb_n": hb_n, "hb_fail": hb_fail, "role_changes": ha_history_changes() - rc0,
         "state_before": st0, "state_after": ha_name(ctx), "cpu_peak": max(cpus) if cpus else None,
         "cpu_avg": round(sum(cpus) / len(cpus), 1) if cpus else None, "ct_base": ct0, "ct_end": ctn}
    print("abuse " + me + ": " + T.dumps(r), flush=True)
    for tid, ok, det in T.abuse_verdict(r):
        t.rec(f"{tid}.{me}" if tid != "S.abuse" else f"S.abuse.{me}", "SKIP" if ok is None else ("PASS" if ok else "FAIL"), f"{me}: {det}")


# ------------------------------------------------------------------ flap storm (R-HA-25, R-HA-30; reuses N12's helpers)
def storm_step(action):
    ifn = N.HA_IF_N
    if action == "flap":
        for _ in range(5):
            L.sh(f"ip link set {ifn} down; sleep 2; ip link set {ifn} up; sleep 2")
    elif action == "keepalived":
        L.sh("systemctl restart keepalived.service")
    elif action == "guard":
        L.sh(f"systemctl restart {W.GUARD}.service")
    elif action == "bounce":
        L.sh("systemctl stop keepalived.service; sleep 15; systemctl start keepalived.service")


def guard_settings():
    try:
        return json.loads(L.sh("cat /etc/dmz/ha-guard.json 2>/dev/null")[1] or "{}")
    except ValueError:
        return {}


def do_flapstorm(ctx, o):
    t, me, d = ctx.t, ctx.node, ctx.dut
    vip = o["mode"] == "vip"
    ha0 = ha_history_changes()
    target = ha_name(ctx) != "MASTER"                                   # the standby is the one that is hammered
    guard_up = W.svc(W.GUARD)
    limit = T.role_limit_from(guard_settings())
    a = time.time()
    b = a + o["flapminutes"] * 60
    flaps = 0
    seen_p, seen_a = [], []
    if target:
        n = 0
        while time.time() < b:
            n += 1
            act = T.storm_actions(vip, n)[-1]
            storm_step(act)
            if act == "flap":
                flaps += 1
                try:                                                    # read the damper right after the flaps: a later guard restart wipes it (report-25)
                    d1 = W.guard_doc()
                    seen_p.append(N.damp_path(d1, "ha_link"))
                    seen_a.append(json.dumps((d1.get("damping") or {}).get("alarms") or []))
                except (OSError, ValueError, AttributeError):
                    pass
            time.sleep(25)
        doc = W.guard_doc()
        p = N.damp_path(doc, "ha_link")
        alarms = json.dumps((doc.get("damping") or {}).get("alarms") or [])
        if guard_up and flaps:
            held = T.damper_seen(seen_p + [p], seen_a + [alarms])
            t.rec(f"S.flapstorm.damped.{me}", "PASS" if held else "FAIL", f"R-HA-25 {me}: HA link damper after {flaps} flap rounds: {p}, alarms {alarms[:120]}")
        else:
            t.rec(f"S.flapstorm.damped.{me}", "SKIP", f"{me}: the guard does not run here ({guard_up}) or no flap round was done")
    else:
        time.sleep(max(0, b - time.time()))
    L.sh(f"ip link set {N.HA_IF_N} up")
    W.kv_put(ctx, f"s.storm.done.{me}", "1")
    W.kv_get(ctx, f"s.storm.done.{W.other(me)}", 600, poll=5)
    time.sleep(T.STORM_SETTLE_S)
    mine = ha_history_changes() - ha0
    W.kv_put(ctx, f"s.storm.changes.{me}", str(mine))
    other = int(W.kv_get(ctx, f"s.storm.changes.{W.other(me)}", 120, poll=5) or 0)
    state = ha_name(ctx)
    W.kv_put(ctx, f"s.storm.state.{me}", state)
    ost = W.kv_get(ctx, f"s.storm.state.{W.other(me)}", 120, poll=5) or ""
    rc, out = d.dmzctl(["ha", "rate-reset"])
    _, doc_out = d.dmzctl(["doctor"], timeout=300)
    for tid, ok, det in T.storm_verdict(mine + other, limit, [state, ost], rc, "AL-HA-30" in doc_out):
        t.rec(f"{tid}.{me}", "PASS" if ok else "FAIL", f"{me}: {det}")
    W.kv_put(ctx, f"s.storm.win.{me}", json.dumps({"windows": [(a, b)]}))
    alive = L.eventually(lambda: W.svc("keepalived"), within=60, every=3)
    t.rec(f"S.flapstorm.restored.{me}", "PASS" if alive else "FAIL", f"{me}: keepalived active after the storm and the limiter reset (rc={rc}): {out[-80:]}")


def s_dut(ctx):
    o = opts()
    t = ctx.t
    d = ctx.dut or L.DUT(ctx.node, t)
    ctx.dut = d
    secs = o["minutes"] * 60
    out = f"{L.STATE}/stress-{ctx.node}.csv"
    try:
        os.remove(out)
    except OSError:
        pass
    stop = threading.Event()

    def keep_armed():                                                   # the dead-man timer is re-armed per block (40 min), a soak block lasts hours
        while not stop.wait(600):
            L.rearm_deadman()

    threading.Thread(target=keep_armed, daemon=True).start()
    k0 = kernel_counters()
    c0 = ctsync_counts()
    sync_off = L.suite_opt("ctsync", "on") == "off"                     # INV-8: the run without conntrackd's sync, to test the sync as the loss's cause
    if sync_off:
        rc, so = L.sh("systemctl stop conntrackd.service", timeout=30)    # not `out`: that is the samples file (run 1691)
        t.rec("S.ctsync-off", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: conntrackd stopped for the run (ctsync: off, INV-8): rc={rc} {so.strip()[-120:]}")
    th = threading.Thread(target=stress.sample, args=(out, secs, SAMPLE_EVERY, lambda: ha_name(ctx), nft_size, stop), daemon=True)
    th.start()
    t0 = time.time()
    if extras(o) or o["holders"]:
        prepare_dut(ctx, o)
    if ha_name(ctx) == "MASTER" and not o["failovers"]:   # INV-8: which packets conntrack calls invalid, 60 s of them, mid-run, private (Loki)
        threading.Thread(target=log_invalid_sample, args=(ctx, min(300, secs // 3)), daemon=True).start()
    try:
        if extras(o):
            timeline(ctx, o, t0, secs)
        else:
            k = 0
            while o["failovers"] and time.time() - t0 < secs - 300:
                at = t0 + FIRST_EVENT + k * EVENT_EVERY
                if at > t0 + secs - 300:
                    break
                time.sleep(max(0, at - time.time()))
                failover_step(ctx, o, k)
                k += 1
        time.sleep(max(0, t0 + secs - time.time()))
    finally:
        if sync_off:
            rc, so = L.sh("systemctl start conntrackd.service", timeout=60)
            print(f"--- conntrackd started again on {ctx.node}: rc={rc} {so.strip()[-120:]}", flush=True)
    stop.set()
    th.join(timeout=60)
    j = stress.judge(out, first_min=min(60, o["minutes"] // 2))          # docs/ci/TESTING.md: growth is judged after the warm-up (the first hour of a long run)
    print("--- soak verdict " + ctx.node + "\n" + json.dumps(j, indent=1), flush=True)
    t.rec("S.rss-fd", "PASS" if not j.get("problems") else "FAIL", f"{ctx.node}: {j.get('problems') or 'no daemon grew past 5 % and no fd leak'}; rss {json.dumps(j.get('rss'))[:300]}")
    t.rec("S.ha-flaps", "PASS" if o["failovers"] or j.get("ha_changes", 0) == 0 else "FAIL",
          f"{ctx.node}: HA state changed {j.get('ha_changes')} times in {j.get('minutes')} min" + (" (failovers on: expected)" if o["failovers"] else " (want 0)"))
    t.rec("S.kernel-drops", "PASS", f"{ctx.node}: kernel counters that rose during the run (information, never a verdict; INV-8): "
          f"{json.dumps(stress.counter_delta(k0, kernel_counters()))[:600]}")
    t.rec("S.ctsync", "PASS", f"{ctx.node}: conntrackd counters that rose during the run (information, never a verdict; INV-8): "
          f"{json.dumps(stress.counter_delta(c0, ctsync_counts()))[:700]}")
    jd = stress.judge_disk(out, first_min=min(60, o["minutes"] // 2))
    print("--- disk verdict " + ctx.node + "\n" + json.dumps(jd, indent=1), flush=True)
    t.rec("S.disk", "PASS" if not jd["problems"] else "FAIL", f"{ctx.node}: {jd['problems'] or 'no directory of dmzd and no part of /run kept growing'}; "
          f"{json.dumps({k: v['per_day_kb'] for k, v in jd['disk'].items()})[:400]} kB/day; free {json.dumps({k: v['lowest_free_pct'] for k, v in jd['fs'].items()})}")
    t.rec("S.memory", "PASS" if j.get("swap_max_mb", 0) < 200 else "FAIL", f"{ctx.node}: lowest MemAvailable {j.get('mem_avail_min_mb')} MB, swap peak {j.get('swap_max_mb')} MB, conntrack peak {j.get('ct_peak')}")
    with open(out) as fh:
        print(f"--- samples {ctx.node}: {sum(1 for _ in fh) - 1} rows in {out}", flush=True)
        fh.seek(0)
        body = fh.read()
    print(f"--- samples-csv BEGIN {ctx.node}\n{body}" + ("" if body.endswith("\n") else "\n") + f"--- samples-csv END {ctx.node}", flush=True)   # tools/soak_report.py reads these blocks


# ------------------------------------------------------------------ cli1
# INV-8: the temporary rule; the whole rule is one shell word in single quotes, so nft gets the prefix in its double quotes (run 1683: the shell stripped them)
INVALID_LOG_RULE = "nft --echo --handle insert rule inet dmz forward 'ct state invalid limit rate 100/second log prefix \"dmz-inv: \" level info flags all'"


def log_invalid_sample(ctx, after):
    """INV-8 (runs 1669 to 1680: conntrack invalid about +20000 on the master, every HTTP failure a 4 s connect timeout): for 60 s a rule at the top of
    dmzd's forward chain logs the packets conntrack calls invalid (an explicit `log` names its logger, as dmzd's own dmz-drop rule does; the
    nf_conntrack_log_invalid route logged nothing in runs 1672 to 1680 because dmzd's nfnetlink_log holds the IPv4 logger). The rule is deleted by its
    handle after; a sample goes to Loki, never the public job log."""
    time.sleep(after)
    rc, out = L.sh(INVALID_LOG_RULE, timeout=10)
    m = re.search(r"# handle (\d+)", out)
    time.sleep(60)
    if m:
        L.sh(f"nft delete rule inet dmz forward handle {m.group(1)}", timeout=10)
    pick = "journalctl -k --since -75s --no-pager | grep 'dmz-inv: '"
    L.diag_private(ctx.t, f"S.invalid.{ctx.node}", [f"echo 'insert rc={rc} handle={m.group(1) if m else None}: {out.strip()[:200]}'", f"{pick} | wc -l",
                                                     f"{pick} | sed -E 's/.*dmz-inv: //; s/ (SRC|DST|MAC)=[^ ]+//g; s/ (SPT|DPT)=[0-9]{{4,5}}/ \\1=eph/g; s/ (ID|SEQ|ACK|LEN|WINDOW|TTL|TOS|PREC|URGP|MARK|RES)=[0-9a-fx]+//g; s/ OPT \\([0-9A-F]+\\)//g' | sort | uniq -c | sort -rn | head -n 25",
                                                     f"{pick} | tail -n 12"])


def ctsync_counts():
    """INV-8: conntrackd's own counters on this node (external inject, message tracking, the sync link), {} when it is not running."""
    rc, out = L.sh("conntrackd -C /etc/conntrackd/conntrackd.conf -s", timeout=15)
    return stress.parse_conntrackd_stats(out) if rc == 0 else {}


def kernel_counters():
    """INV-8: conntrack statistics, softnet and interface drops of this node, summed (stress.parse_*)."""
    out = {}
    rc, txt = L.sh("conntrack -S", timeout=15)
    if rc == 0:
        out.update(stress.parse_conntrack_stats(txt))
    try:
        with open("/proc/net/softnet_stat") as fh:
            out.update(stress.parse_softnet(fh.read()))
    except OSError:
        pass
    rc, js = L.sh("ip -s -j link", timeout=15)
    if rc == 0:
        try:
            out.update(stress.parse_link_drops(js))
        except ValueError:
            pass
    return out


def lift_nofile():
    """The load process holds every connection as a descriptor: 50000 held connections need more than the 1024 soft / 524288 hard of a service."""
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (1048576, 1048576))
    except (ValueError, OSError):
        pass


def cli_extras(ctx, o, res, load_t0):
    """cli1's verdicts that need the load's own records: the applies' windows against the held connections and the probe, the storm's window against the probe."""
    t = ctx.t
    ho, pr = res["holders"], res["probe"]
    gaps = pr["outages"]
    if o["applies"]:
        wins = []
        for n in ("hosta", "hostb"):
            v = W.kv_get(ctx, f"s.applies.{n}", 60, poll=5)
            if v:
                wins += [tuple(w) for w in json.loads(v)["windows"]]
        if not wins:
            t.rec("S.applies", "SKIP", "no apply window was reported (the applies did not run)")
        else:
            lost = T.lost_inside(ho.get("lost_at") or [], wins)
            for tid, ok, det in T.applies_verdict([("window", 0, 0.0)] * len(wins), lost, wins, T.worst_outage_in(gaps, load_t0, wins)):
                if tid != "S.applies.rc":                               # the rc rows are the DUTs' own
                    t.rec(tid, "PASS" if ok else "FAIL", det)
    if o["flapstorm"]:
        wins = []
        for n in ("hosta", "hostb"):
            v = W.kv_get(ctx, f"s.storm.win.{n}", 60, poll=5)
            if v:
                wins += [tuple(w) for w in json.loads(v)["windows"]]
        worst = T.worst_outage_in(gaps, load_t0, wins)
        t.rec("S.flapstorm.outage", "PASS" if wins and worst < T.FAILOVER_LIMIT_S else ("SKIP" if not wins else "FAIL"),
              f"probe outage during the storm window {worst:.1f} s (want < {T.FAILOVER_LIMIT_S:.0f} s per real failover; the soak limit)")


def s_cli(ctx):
    o = opts()
    t = ctx.t
    ld = LOAD["torture" if o["torture"] else "soak"]
    secs = o["minutes"] * 60
    host = target(o)
    holders = holders_of(o, ld)
    wide = L.suite_opt("ports", "default") == "wide"                    # INV-8: the client's whole range on purpose, to test port reuse as the loss's cause
    if T.needs_port_range(holders) or wide:                             # one source IP to one destination ip:port: 28232 ports by default, run 30's kind of limit
        rc, out = L.sh("sysctl -w net.ipv4.ip_local_port_range='1024 65535'", ns=L.NETNS)
        why = "ports: wide (INV-8)" if wide and not T.needs_port_range(holders) else f"{holders} held connections need more than the default ephemeral range"
        t.rec("S.port-range", "PASS" if rc == 0 else "FAIL", f"{why}: {out[-80:]}")
    cmd = ["ip", "netns", "exec", L.NETNS, "python3", f"{L.STATE}/bin/stress.py", "load", "--host", host, "--seconds", str(secs),
           "--http-rate", str(ld["http"]), "--udp-rate", str(ld["udp"]), "--holders", str(holders), "--churn", str(ld["churn"]), "--probe"]
    if o["failovers"]:                                                  # run 657: TCP backoff (+12.6 s, +25.4 s) outlasts a 20 s silence after a 10 s outage
        cmd += ["--silence", str(2 * HARD_LIMIT)]
    load_t0 = time.time()
    irtt = []
    if o["failovers"] and IB.have_irtt(ctx, "irtt.failovers.voice"):    # ONE voice stream across the whole window: every failover and takeback is a gap in it (the offsets are in the job log)
        irtt = IB.start_probes(ctx, IRTT_CLIENTS, {"cli1": ctx.cli.lease.ip, "cliw": host}, IRTT_DIR, "voice", secs, ns=L.NETNS)
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=lift_nofile)
    if o["abuse"]:
        threading.Thread(target=cli_abuse, args=(ctx, o), daemon=True).start()
    iperf = []
    t0 = time.time()
    if o["torture"]:
        k = 0
        while time.time() - t0 < secs - 150:
            time.sleep(max(0, t0 + 60 + k * 1800 - time.time()))
            if time.time() - t0 > secs - 150:
                break
            for streams, rev in ((1, False), (1, True), (4, False), (4, True)):
                r = stress.iperf(host, seconds=20, streams=streams, reverse=rev, prefix=["ip", "netns", "exec", L.NETNS])
                iperf.append((streams, rev, r))
                print(f"iperf3 {streams} stream(s){' reverse' if rev else ''}: {r}", flush=True)
            k += 1
    out, err = p.communicate(timeout=max(60, secs - (time.time() - t0) + 300))
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        t.rec("S.load", "ERROR", f"the load process gave no result: rc={p.returncode} {err[-300:]}")
        return
    print("--- load result\n" + json.dumps(res, indent=1), flush=True)
    http, udp, ho, pr = res["http"], res["udp"], res["holders"], res["probe"]
    gaps = pr["outages"]
    worst = max((g[1] for g in gaps), default=0.0)
    limit = HARD_LIMIT if o["failovers"] else 5.0
    t.rec("S.http", "PASS" if (o["failovers"] or (http["loss_pct"] or 0) < 0.1) else "FAIL",
          f"{http['ok']} requests, {http['fail']} failed ({http['loss_pct']} %), p50 {http['p50_ms']} ms p99 {http['p99_ms']} ms" + ("" if not o["failovers"] else " (failovers on: loss is the outages)")
          + (f"; failures by kind {http['fail_kinds']}" if http.get("fail_kinds") else ""))
    t.rec("S.udp", "PASS" if (o["failovers"] or (udp["loss_pct"] or 0) < 0.1) else "FAIL", f"udp echo {udp['ok']} ok, {udp['fail']} lost ({udp['loss_pct']} %)")
    t.rec("S.outage", "PASS" if worst < limit else "FAIL", f"probe: {pr['n']} requests, longest outage {worst:.1f} s (want < {limit:.0f} s), gaps {[(round(a), round(b, 1)) for a, b in gaps]}")
    if irtt:
        IB.verify(ctx, "irtt.failovers.voice", IRTT_CLIENTS, {"cli1": ctx.cli.lease.ip, "cliw": host}, IRTT_DIR, "voice", {"max_outage_ms": IRTT_MAX_OUTAGE_MS}, 120,
                  tag="S.irtt.failovers.voice")
    allowed = int(ho["wanted"] * 0.1) if o["failovers"] else 0
    t.rec("S.holders", "PASS" if ho["lost"] <= allowed and ho["opened"] >= ho["wanted"] * 0.99 else "FAIL",
          f"{ho['opened']} of {ho['wanted']} connections opened ({ho['open_failed']} refused), {ho['lost']} lost (allowed {allowed}): {ho['errors']}")
    if ld["churn"]:
        ch = res["churn"]
        t.rec("S.churn", "PASS" if (ch["loss_pct"] or 0) < 1.0 or o["failovers"] else "FAIL", f"short connections {ch['ok']} ok, {ch['fail']} failed ({ch['loss_pct']} %)")
    if T.any_extra(o):
        cli_extras(ctx, o, res, load_t0)
    for streams, rev, r in iperf:
        t.rec(f"S.iperf.{streams}{'r' if rev else 'f'}", "PASS" if r.get("gbit") else "FAIL", f"{streams} stream(s){' reverse' if rev else ''}: {r}")


def blocks():
    o = opts()

    def G(name, funcs, timeout=300):
        return Block(name, {k: W.gated(name, f) for k, f in funcs.items()}, timeout)

    run_t = o["minutes"] * 60 + 900
    if o["mode"] == "shared":
        pre = [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
               G("fixture", {"cliw": W.w_fixture}, 300),
               G("apply", {"dut": W.d_apply, "cliw": W.w_prep}, 1500),
               G("sw1", {"dut": W.d_sw1, "cliw": W.w_sw1}, 600),
               G("clients", {"cli1": W.c_clients}, 420),
               G("settle", {"dut": W.settle("S.pre", manual=True)}, 420)]
    else:
        pre = [Block("apply", {"dut": B.b_apply, "wan": B.w_prep}, 1500),
               Block("haup", {"dut": B.d_haup}, 300),
               Block("clients", {"client": B.c_clients}, 300)]
    return pre + [Block("s-serve", {"wan": s_serve}, 120),
                  Block("s-run", {"dut": s_dut, "cli1": s_cli, "cliw": s_cliw}, run_t),
                  Block("s-end", {"wan": s_stop_serve}, 120)]
