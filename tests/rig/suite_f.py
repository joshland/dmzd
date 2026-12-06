#!/usr/bin/env python3
"""Phases F (manual failover) and G (violent failover): the mesh of phase M, under iperf3 traffic between all three clients, with a failover of both
HA pairs while the traffic runs. Ids `F.<id>` / `G.<id>`. The setup is phase M's blocks (suite_m.py), unchanged.

Traffic: iperf3 servers on cli1, cli2 and sa-cli; six TCP flows, every client to each of the other two (a 3-way mesh of flows, each direction),
240 s long, one-second reports (JSON). They start in f-flows and run in the background, across the failover.

Failover, both pairs at once (rig-1: hosta -> hostb; rig-sa: sa-a -> sa-b):
    manual   F  `dmzctl ha failover` on the master (demote: the partner takes over, the VIP and the lease move)
    violent  G  `kill -9` of the dmzd HA process on the master, then a forced reboot of the master (systemctl reboot -ff, after 10 s)

Checks: the partner becomes MASTER within 90 s and holds the VIP (10.77.5.170 on ens18; the shared-WAN lease 10.77.9.170 for sa); the flows keep
moving: no gap longer than the limit in any flow's one-second reports (manual 45 s, violent 120 s), each flow carried data; the site tunnels handshake
again on the new master (wg latest-handshakes in the `remote` namespace); the new masters' doctor exits 0 or 1. A violent run also expects the
master's own job to fail (it reboots); that is recorded as expected, not as a check.
"""
import json
import os
import subprocess
import sys
import time

import irttblocks as IB
import irttflow as IF
import suite_b as B
import suite_m as MS
import suitelib as L
from suitelib import Block

CLIENTS = ["cli1", "cli2", "sa-cli"]
IP = {"cli1": "10.50.17.21", "cli2": "10.200.17.21", "sa-cli": "10.100.17.21"}
FLOW_SECONDS = 240
SETTLE_SECONDS = 60
GAP_LIMIT = {"manual": 45, "violent": 120}           # seconds without a report above the floor, per flow
FLOOR_BPS = 1e5                                        # 100 kbit/s: below this a one-second report counts as silence
MASTERS = {"hosta": "hostb", "sa-a": "sa-b"}           # the node that fails over -> its partner
VIP_CHECK = {"hostb": ("ens18", "10.77.5.170"), "sa-b": ("wan0", "10.77.9.170")}
FLOW_DIR = "/var/tmp/f-flows"
# iperf3 runs one test at a time per server: two clients sending to one server collide (run 77: "the server is busy"). Each source therefore has its own
# port on every destination: flows from cli1 go to port 5201, from cli2 to 5202, from sa-cli to 5203, on whichever client they end.
PORT = {"cli1": 5201, "cli2": 5202, "sa-cli": 5203}
PARTNERS = {}   # the story runner reads it (suite.py run_phase): the traffic has no partner mapping
PARAMS = {"F": "manual", "G": "violent"}


def mode_of(ctx):
    return PARAMS.get(ctx.phase, "manual")


# ------------------------------------------------------------------ traffic
def f_iperf_srv(ctx):
    """One iperf3 server per source that sends to this client, each on its own port (PORT)."""
    t, n = ctx.t, ctx.node
    if n not in CLIENTS:
        return
    IB.start_server(ctx, f"{ctx.phase}.irtt.server.{n}")      # the fixed-rate UDP probes of f_flows (irttflow.py), beside the iperf3 flows
    L.sh("pkill -x iperf3 2>/dev/null; sleep 1", timeout=30)
    ports = [PORT[s] for s in CLIENTS if s != n]
    for p in ports:
        L.sh(f"iperf3 -s -D -p {p}", timeout=30)
    rc, out = L.sh("pgrep -x iperf3 | wc -l", timeout=10)
    t.rec(f"{ctx.phase}.iperf.server.{n}", "PASS" if int(out.strip() or 0) >= len(ports) else "FAIL", f"iperf3 servers on {n}: ports {ports}, running {out.strip()}")


def f_flows(ctx):
    t, n = ctx.t, ctx.node
    if n not in CLIENTS:
        return
    os.makedirs(FLOW_DIR, exist_ok=True)
    started = []
    for dst in CLIENTS:
        if dst == n:
            continue
        path = os.path.join(FLOW_DIR, f"{n}-{dst}.json")
        if os.path.exists(path):
            os.remove(path)
        cmd = ["iperf3", "-c", IP[dst], "-p", str(PORT[n]), "-t", str(FLOW_SECONDS), "-i", "1", "-J", "--logfile", path]
        started.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))
    if IF.binary():
        # the failover's cost in packets: a voice and a game stream to each other client, for as long as the iperf3 flows, one record per pair at the end
        for profile in IF.PROFILES:
            started += IB.start_probes(ctx, CLIENTS, IP, os.path.join(FLOW_DIR, "irtt-" + profile), profile, FLOW_SECONDS)
    ctx.data["flows"] = started
    want = 2 + (2 * len(IF.PROFILES) if IF.binary() else 0)
    t.rec(f"{ctx.phase}.flows.{n}", "PASS" if len(started) == want else "FAIL", f"{n} started {len(started)} flows ({FLOW_SECONDS} s each) to {[d for d in CLIENTS if d != n]}: iperf3 and {'irtt ' + '+'.join(IF.PROFILES) if IF.binary() else 'no irtt (no binary)'}")


def f_settle(ctx):
    time.sleep(SETTLE_SECONDS)


# ------------------------------------------------------------------ failover
def f_failover(ctx):
    t, n = ctx.t, ctx.node
    mode = mode_of(ctx)
    if n in MASTERS:
        if mode == "manual":
            rc, out = ctx.dut.dmzctl(["ha", "failover"])
            t.rec(f"{ctx.phase}.failover.{n}", "PASS" if rc == 0 else "FAIL", f"manual failover on {n}: rc {rc} {out[-160:]}")
        else:
            L.sh("pkill -9 -x dmzd; systemctl kill -s KILL dmz-ha-guard.service 2>/dev/null", timeout=30)
            L.sh("systemd-run --on-active=10 --unit dmz-f-reboot systemctl reboot --force --force", timeout=30)
            t.rec(f"{ctx.phase}.kill.{n}", "PASS", f"kill -9 of dmzd and the HA guard on {n}; a forced reboot in 10 s (expected: the job ends here)")
        return
    if n in MASTERS.values():
        want = "MASTER"
        st = B.wait_state(ctx.dut, want, 90)
        t.rec(f"{ctx.phase}.takeover.{n}", "PASS" if st == want else "FAIL", f"{n} is {st} within 90 s of the failover (want {want})")
        dev, addr = VIP_CHECK[n]
        # the shared-WAN VIP appears when the WAN pivot has made wan0 and taken the lease, a few seconds after MASTER (run 388: wan0 was added 4 s after MASTER and the
        # check ran in between): poll for it
        end = time.time() + 45
        while True:
            rc, out = L.sh(f"ip -4 -br addr show {dev}")
            if addr in out or time.time() >= end:
                break
            time.sleep(2)
        t.rec(f"{ctx.phase}.vip.{n}", "PASS" if addr in out else "FAIL", f"{n} holds {addr} on {dev}: {out.strip()[:100]}")


def f_handshakes(ctx):
    t, n = ctx.t, ctx.node
    if n not in MASTERS.values():
        return
    time.sleep(30)
    # In the violent run the old master reboots and, back within about 30 s, takes the role again (rig 1 preempts; rig-sa's takeback): the site peers
    # are held by the master only (Q-HA-6), so the partner, standby again, rightly has none (runs 835, 898). The data path through the takeover is
    # judged by the flows' longest silence (verify); this check only means something on a node that is still the master.
    st, _ = B.ha_state(ctx.dut)
    if st != "MASTER":
        t.rec(f"{ctx.phase}.handshakes.{n}", "SKIP", f"{n} is {st} again at the check: its partner took the role back, so it holds no site peers (Q-HA-6)")
        return
    rc, out = L.sh("ip netns exec remote wg show all latest-handshakes", timeout=20)
    now = time.time()
    ages = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1].isdigit() and int(parts[-1]) > 0:
            ages.append(now - int(parts[-1]))
    t.rec(f"{ctx.phase}.handshakes.{n}", "PASS" if ages and min(ages) < 180 else "FAIL",
          f"{n}: site tunnels handshake again (newest {min(ages):.0f} s ago, {len(ages)} peers)" if ages else f"{n}: no site handshake in the remote namespace (rc {rc}: {' | '.join(out.split(chr(10)))[-200:] or 'no output'})")


# ------------------------------------------------------------------ verify
def analyse(path):
    """-> (avg bit/s, the longest run of seconds below FLOOR_BPS, bytes received, iperf3's error text or ''), from one iperf3 JSON file."""
    with open(path) as fh:
        doc = json.load(fh)
    if "error" in doc:
        return 0.0, 0, 0, str(doc["error"])
    bps = [iv["sum"]["bits_per_second"] for iv in doc.get("intervals", [])]
    gap = run = 0
    for b in bps:
        run = run + 1 if b < FLOOR_BPS else 0
        gap = max(gap, run)
    end = doc.get("end", {}).get("sum_received", {})
    return end.get("bits_per_second", 0.0), gap, end.get("bytes", 0), ""


def f_verify(ctx):
    t, n = ctx.t, ctx.node
    if n not in CLIENTS:
        return
    limit = GAP_LIMIT[mode_of(ctx)]
    deadline = time.time() + FLOW_SECONDS + 240
    for dst in CLIENTS:
        if dst == n:
            continue
        path = os.path.join(FLOW_DIR, f"{n}-{dst}.json")
        while time.time() < deadline and not (os.path.exists(path) and '"end"' in open(path).read()):
            time.sleep(5)
        if not os.path.exists(path):
            t.rec(f"{ctx.phase}.flow.{n}-{dst}", "FAIL", "no iperf3 report")
            continue
        avg, gap, nbytes, err = analyse(path)
        ok = nbytes > 0 and gap <= limit and not err
        detail = f"{n} -> {dst}: {avg / 1e6:.1f} Mbit/s average, {nbytes / 1e6:.0f} MB, the longest silence {gap} s (limit {limit} s)"
        t.rec(f"{ctx.phase}.flow.{n}-{dst}", "PASS" if ok else "FAIL", detail + (f"; iperf3 said: {err}" if err else ""))


def f_irtt_verify(ctx):
    """The packet-level cost of the failover, per pair and profile: the longest outage in milliseconds (the number keepalived's baseline and keepalive-dmzd
    are compared on), loss by direction, duplicates, late packets, rtt and jitter. Judged against the same silence limit as the iperf3 flows; the figures are the finding."""
    t, n = ctx.t, ctx.node
    if n not in CLIENTS or not IF.binary():
        return
    limits = {"max_outage_ms": GAP_LIMIT[mode_of(ctx)] * 1000}
    for profile in IF.PROFILES:
        IB.verify(ctx, f"{ctx.phase}.irtt.{profile}", CLIENTS, IP, os.path.join(FLOW_DIR, "irtt-" + profile), profile, limits, FLOW_SECONDS + 240)


def f_doctor(ctx):
    t, n = ctx.t, ctx.node
    if n not in MASTERS.values():
        return
    rc, out = ctx.dut.doctor_settled()                    # the violent and manual failovers trip R-HA-30 by design (AL-HA-30); the doctor is judged on a settled pair
    why = ""
    try:
        doc = json.loads(out)
        code = doc.get("exit")
        bad = [f"{f.get('check')}: {str(f.get('text'))[:90]}" for f in doc.get("findings") or [] if f.get("level") == "defect"]
        why = "; " + " | ".join(bad[:4]) if bad else ""
    except ValueError:
        code = None
    t.rec(f"{ctx.phase}.doctor.{n}", "PASS" if code in (0, 1) else "FAIL", f"dmzctl doctor on the new master {n}: exit {code}{why}")


def rule_bytes():
    """{counter name: bytes} of this node's tunnel accounting counters (performance.tunnel_counters: tun_<tunnel>_<out|in>), from `nft -j list counters`."""
    rc, out = L.sh("nft -j list counters", timeout=60)
    try:
        doc = json.loads(out)
    except ValueError:
        return {}
    return {e["counter"]["name"]: e["counter"].get("bytes", 0) for e in doc.get("nftables", [])
            if "counter" in e and e["counter"].get("name", "").startswith("tun_")}


LEAKS = ("nat_leak", "tunnel_leak")


def leak_packets():
    """{counter: packets} of the drop counters that catch an unNATed LAN packet (R-NAT-8) and a tunnel network sent to the WAN (R-FW-45)."""
    rc, out = L.sh("nft -j list counters", timeout=60)
    try:
        doc = json.loads(out)
    except ValueError:
        return {}
    return {e["counter"]["name"]: e["counter"].get("packets", 0) for e in doc.get("nftables", [])
            if "counter" in e and e["counter"].get("name") in LEAKS}


def f_acct_before(ctx):
    if ctx.node in MS.DUTS:
        ctx.data["acct"] = rule_bytes()
        ctx.data["leaks"] = leak_packets()


def f_acct_after(ctx):
    t, n = ctx.t, ctx.node
    if n not in MS.DUTS:
        return
    before = ctx.data.get("acct", {})
    after = rule_bytes()
    moved = sum(max(0, after.get(k, 0) - before.get(k, 0)) for k in after)
    ctx.data["acct_moved"] = moved
    lb, la = ctx.data.get("leaks", {}), leak_packets()     # report-99 step 3: what the drops caught across the failovers (information)
    caught = {k: la.get(k, 0) - lb.get(k, 0) for k in LEAKS if k in la}
    t.rec(f"{ctx.phase}.leaks.{n}", "PASS", f"{n}: dropped during the traffic test and failovers: " +
          (", ".join(f"{k} {v} packets" for k, v in caught.items()) or "no leak counters loaded"))
    if n == "hostc":   # the rig-2 site carries the traffic whichever way the rig-1 and sa pairs fail over: its tunnel counters must have counted it
        t.rec(f"{ctx.phase}.acct", "PASS" if moved > 0 else "FAIL",
              f"hostc's tunnel counters counted {moved / 1e6:.1f} MB during the traffic test (dmz_nft_counter_bytes_total, name tun_*)")
    else:
        t.rec(f"{ctx.phase}.acct.{n}", "PASS", f"{n}: the tunnel counters counted {moved / 1e6:.1f} MB during the traffic test (information)")


def blocks_for(phase):
    """The setup blocks of phase M (the mesh comes up and passes its checks) and then the failover blocks."""
    setup = [b for b in MS.setup_blocks() if b.name != "m-harness"]
    failover = [
        Block(f"{phase.lower()}-acct0", {n: f_acct_before for n in list(MS.DUTS)}, timeout=120),
        Block(f"{phase.lower()}-iperf", {n: f_iperf_srv for n in CLIENTS}, timeout=180),
        Block(f"{phase.lower()}-flows", {n: f_flows for n in CLIENTS}, timeout=300),
        Block(f"{phase.lower()}-settle", {n: f_settle for n in list(MS.DUTS) + CLIENTS}, timeout=SETTLE_SECONDS + 300),
        Block(f"{phase.lower()}-failover", {n: f_failover for n in list(MASTERS) + list(MASTERS.values())}, timeout=300),
        Block(f"{phase.lower()}-settle2", {n: f_settle for n in list(MS.DUTS) + CLIENTS}, timeout=SETTLE_SECONDS + 300),
        Block(f"{phase.lower()}-handshakes", {n: f_handshakes for n in MASTERS.values()}, timeout=300),
        Block(f"{phase.lower()}-verify", {n: f_verify for n in CLIENTS}, timeout=FLOW_SECONDS + 900),
        Block(f"{phase.lower()}-irtt", {n: f_irtt_verify for n in CLIENTS}, timeout=FLOW_SECONDS + 900),
        Block(f"{phase.lower()}-acct1", {n: f_acct_after for n in list(MS.DUTS)}, timeout=180),
        Block(f"{phase.lower()}-doctor", {n: f_doctor for n in MASTERS.values()}, timeout=300),
        Block(f"{phase.lower()}-harness", {"cliw": MS.m_harness}, timeout=300),
    ]
    return setup + failover


def blocks():
    """Phase F: the manual failover."""
    return blocks_for("F")


def cleanup(node, t):
    if node in CLIENTS:
        L.sh("pkill -x iperf3 2>/dev/null; rm -rf " + FLOW_DIR, timeout=30)
        IB.stop()
        t.rec("cleanup.iperf", "PASS", "iperf3 and irtt stopped")
    return MS.cleanup(node, t)
