#!/usr/bin/env python3
"""Phase S: soak and torture (docs/TESTING.md tier 5) on an HA pair, in either mode. Ids are `S.<id>`.

SUITE options (tests/rig/SUITE or the dispatch input):
    stress: shared|vip      shared-ha (phase W's fixture, one WAN MAC and lease) or vip-ha (phase B's pair with the WAN VIP); default shared
    minutes: N              length of the load window, default 120
    failovers: on|off       alternate a soft and a hard failover every 15 minutes under load (the first after 10); default off
    torture: on|off         heavy load (15000 held connections, 150 short connections a second, iperf3 windows every 30 minutes); default off (soak load)

The pair is configured as in W (SW0 to SW1, then the client) or as in B; then cliw serves (stress.py serve, iperf3 -s), cli1 loads through the pair's
NAT, and both DUTs sample dmzd and the service daemons into a CSV every 30 s. At the end stress.judge decides RSS and fd growth, conntrack headroom
and HA flaps. Failure under load (R-HA, docs/TESTING.md torture 4): the outage of the probe through every failover stays under the formula's limit,
and held connections survive (conntrackd).
"""
import json
import os
import subprocess
import threading
import time

import stress
import suite_b as B
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
SOFT_LIMIT = 20.0            # seconds, as phase W (SW4)
HARD_LIMIT = 30.0            # as phase W (SW5)
FIRST_EVENT = 600
EVENT_EVERY = 900
SAMPLE_EVERY = 30
LOAD = {"soak": {"http": 200, "udp": 100, "holders": 20, "churn": 0},
        "torture": {"http": 400, "udp": 200, "holders": 15000, "churn": 150}}


def opts():
    return {"mode": L.suite_opt("stress", "shared"), "minutes": L.suite_opt("minutes", 120),
            "failovers": L.suite_opt("failovers", "off") == "on", "torture": L.suite_opt("torture", "off") == "on"}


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
    # one thread per connection: lift systemd's default task and fd limits (run 30: 5119 of 15000 holders opened, the sink refused the churn)
    ok1, out1 = L.systemd_run("rig-stress-srv", f"python3 {L.STATE}/bin/stress.py serve --bind 0.0.0.0", ns=ns,
                              props=("TasksMax=infinity", "LimitNOFILE=1048576"))
    ok2, out2 = (L.systemd_run("rig-stress-iperf", "iperf3 -s -p 5201", ns=ns) if ns else (True, "iperf3 -s already runs on cliw (coord-start)"))
    ctx.t.rec("S.serve", "PASS" if ok1 and ok2 else "FAIL", f"sink/hold servers {ok1}, iperf3 server {ok2} {out1[-80:]} {out2[-80:]}")


def s_stop_serve(ctx):
    L.sh("systemctl stop rig-stress-srv.service rig-stress-iperf.service 2>/dev/null")


def s_cliw(ctx):
    o = opts()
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
    th = threading.Thread(target=stress.sample, args=(out, secs, SAMPLE_EVERY, lambda: ha_name(ctx), nft_size, stop), daemon=True)
    th.start()
    t0 = time.time()
    k = 0
    while o["failovers"] and time.time() - t0 < secs - 300:
        at = t0 + FIRST_EVENT + k * EVENT_EVERY
        if at > t0 + secs - 300:
            break
        time.sleep(max(0, at - time.time()))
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
        k += 1
    time.sleep(max(0, t0 + secs - time.time()))
    stop.set()
    th.join(timeout=60)
    j = stress.judge(out, first_min=min(60, o["minutes"] // 2))          # docs/TESTING.md: growth is judged after the warm-up (the first hour of a long run)
    print("--- soak verdict " + ctx.node + "\n" + json.dumps(j, indent=1), flush=True)
    t.rec("S.rss-fd", "PASS" if not j.get("problems") else "FAIL", f"{ctx.node}: {j.get('problems') or 'no daemon grew past 5 % and no fd leak'}; rss {json.dumps(j.get('rss'))[:300]}")
    t.rec("S.ha-flaps", "PASS" if o["failovers"] or j.get("ha_changes", 0) == 0 else "FAIL",
          f"{ctx.node}: HA state changed {j.get('ha_changes')} times in {j.get('minutes')} min" + (" (failovers on: expected)" if o["failovers"] else " (want 0)"))
    t.rec("S.memory", "PASS" if j.get("swap_max_mb", 0) < 200 else "FAIL", f"{ctx.node}: lowest MemAvailable {j.get('mem_avail_min_mb')} MB, swap peak {j.get('swap_max_mb')} MB, conntrack peak {j.get('ct_peak')}")
    with open(out) as fh:
        print(f"--- samples {ctx.node}: {sum(1 for _ in fh) - 1} rows in {out}", flush=True)
        fh.seek(0)
        body = fh.read()
    print(f"--- samples-csv BEGIN {ctx.node}\n{body}" + ("" if body.endswith("\n") else "\n") + f"--- samples-csv END {ctx.node}", flush=True)   # tools/soak_report.py reads these blocks


# ------------------------------------------------------------------ cli1
def s_cli(ctx):
    o = opts()
    t = ctx.t
    ld = LOAD["torture" if o["torture"] else "soak"]
    secs = o["minutes"] * 60
    host = target(o)
    cmd = ["ip", "netns", "exec", L.NETNS, "python3", f"{L.STATE}/bin/stress.py", "load", "--host", host, "--seconds", str(secs),
           "--http-rate", str(ld["http"]), "--udp-rate", str(ld["udp"]), "--holders", str(ld["holders"]), "--churn", str(ld["churn"]), "--probe"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
          f"{http['ok']} requests, {http['fail']} failed ({http['loss_pct']} %), p50 {http['p50_ms']} ms p99 {http['p99_ms']} ms" + ("" if not o["failovers"] else " (failovers on: loss is the outages)"))
    t.rec("S.udp", "PASS" if (o["failovers"] or (udp["loss_pct"] or 0) < 0.1) else "FAIL", f"udp echo {udp['ok']} ok, {udp['fail']} lost ({udp['loss_pct']} %)")
    t.rec("S.outage", "PASS" if worst < limit else "FAIL", f"probe: {pr['n']} requests, longest outage {worst:.1f} s (want < {limit:.0f} s), gaps {[(round(a), round(b, 1)) for a, b in gaps]}")
    allowed = int(ho["wanted"] * 0.1) if o["failovers"] else 0
    t.rec("S.holders", "PASS" if ho["lost"] <= allowed and ho["opened"] >= ho["wanted"] * 0.99 else "FAIL",
          f"{ho['opened']} of {ho['wanted']} connections opened ({ho['open_failed']} refused), {ho['lost']} lost (allowed {allowed}): {ho['errors']}")
    if ld["churn"]:
        ch = res["churn"]
        t.rec("S.churn", "PASS" if (ch["loss_pct"] or 0) < 1.0 or o["failovers"] else "FAIL", f"short connections {ch['ok']} ok, {ch['fail']} failed ({ch['loss_pct']} %)")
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
