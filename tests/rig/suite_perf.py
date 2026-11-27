#!/usr/bin/env python3
"""Performance phases P (tunnel accounting on) and Q (accounting off): the standard three-way client-to-client load test of the mesh. See
docs/ci/PERFORMANCE_TEST.md for the method, the gates and how to read the numbers.

The mesh of phase M comes up (its checks run), then:
    p-iperf   iperf3 servers on the three clients, one port per source (as phase F)
    p-irq     the DUTs apply the SUITE `irq:` option (irqtune.py: irqbalance on/off, fixed queue affinity, RPS); `base` or none changes nothing
    p-cpu0    every node records its shape (nodeshape.shape: vCPUs, irqbalance, NIC queues and their IRQ affinity) and takes a CPU snapshot
              (/proc/stat) and a per-CPU snapshot (stat with steal, NET_RX softirqs, softnet, NIC queue interrupts) at the start of the window
    p-flows   six TCP flows, every client to each of the other two, PARALLEL streams each, for FLOW_SECONDS, one JSON report per flow
    p-verify  the clients wait for their flows and read the reports: throughput, retransmits, errors
    p-cpu1    every node takes a second snapshot and reports its CPU busy share over the window, and the per-CPU line: busy, softirq and steal
              per CPU, the softirq imbalance, softnet drops and squeezes, and each NIC queue interrupt's rate and CPU (docs/ci/PROXMOX-TUNING.md)
    p-doctor  dmzctl doctor on the five DUTs: 0 or 1

Phase P runs with the tunnels' accounting on (performance.tunnel_counters), Q with it off. Both set NIC queues to one per vCPU (mesh.QUEUES).
"""
import json
import os
import subprocess
import sys
import time

import suite_f as F
import suite_m as MS
import irqtune
import nodeshape
import perftune
import suitelib as L
from suitelib import Block

FLOW_SECONDS = 420                 # seven minutes: inside the 5 to 10 minute standard
STREAMS = 4                        # parallel TCP streams per flow (spreads the flows over the NIC queues)
REPORT_INTERVAL = 10
PERF_DIR = "/var/tmp/perf-flows"
CPU_FILE = "/var/tmp/perf-cpu.json"
DUTS = ["hosta", "hostb", "hostc", "sa-a", "sa-b"]
CLIENTS = F.CLIENTS
PARAMS = {"P": ("on", "tunnel accounting ON"), "Q": ("off", "tunnel accounting OFF")}
SETUP_SKIP = {"m-scan", "m-exc-probe", "m-exc-count", "m-harness"}      # the scans and drop checks are not part of the performance run
PARTNERS = {}   # the story runner reads it (suite.py run_phase)


def label(ctx):
    return PARAMS.get(ctx.phase, ("on", "?"))[1]


def cpu_snapshot():
    with open("/proc/stat") as fh:
        vals = [int(x) for x in fh.readline().split()[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)            # idle + iowait
    return {"total": sum(vals), "idle": idle}


def p_cpu0(ctx):
    t, n = ctx.t, ctx.node
    try:
        sh = nodeshape.shape()
        t.rec(f"{ctx.phase}.shape.{n}", "PASS", f"{n}: {nodeshape.shape_line(sh)}")
        ctx.data["shape0"] = (time.time(), sh["irq_pattern"], nodeshape.snapshot(sh["irq_pattern"]))
    except Exception as e:                    # the shape is a measurement: it never fails the run
        t.rec(f"{ctx.phase}.shape.{n}", "SKIP", f"{n}: shape not read: {e}")
    ctx.data["cpu0"] = cpu_snapshot()


def p_cpu1(ctx):
    t, n = ctx.t, ctx.node
    snap0 = ctx.data.get("cpu0")
    if not snap0:
        t.rec(f"{ctx.phase}.cpu.{n}", "FAIL", "no first snapshot")
        return
    snap1 = cpu_snapshot()
    dt = snap1["total"] - snap0["total"]
    busy = 100.0 * (1 - (snap1["idle"] - snap0["idle"]) / dt) if dt else 0.0
    ctx.data["cpu_busy"] = busy
    t.rec(f"{ctx.phase}.cpu.{n}", "PASS", f"{n}: CPU busy {busy:.1f}% over the window ({os.cpu_count()} vCPUs)")
    if ctx.data.get("shape0"):
        t0, pat, s0 = ctx.data["shape0"]
        try:
            d = nodeshape.delta(s0, nodeshape.snapshot(pat), time.time() - t0)
            t.rec(f"{ctx.phase}.percpu.{n}", "PASS", f"{n}: {nodeshape.percpu_line(d)}")
        except Exception as e:
            t.rec(f"{ctx.phase}.percpu.{n}", "SKIP", f"{n}: per-CPU window not read: {e}")


def p_flows(ctx):
    t, n = ctx.t, ctx.node
    if n not in CLIENTS:
        return
    os.makedirs(PERF_DIR, exist_ok=True)
    started = []
    for dst in CLIENTS:
        if dst == n:
            continue
        path = os.path.join(PERF_DIR, f"{n}-{dst}.json")
        if os.path.exists(path):
            os.remove(path)
        cmd = ["iperf3", "-c", F.IP[dst], "-p", str(F.PORT[n]), "-P", str(STREAMS), "-t", str(FLOW_SECONDS),
               "-i", str(REPORT_INTERVAL), "-J", "--logfile", path]
        started.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))
    ctx.data["perf_flows"] = started
    t.rec(f"{ctx.phase}.flows.{n}", "PASS" if len(started) == 2 else "FAIL",
          f"{n} started {len(started)} flows of {STREAMS} streams for {FLOW_SECONDS} s, {label(ctx)}")


def p_verify(ctx):
    t, n = ctx.t, ctx.node
    if n not in CLIENTS:
        return
    deadline = time.time() + FLOW_SECONDS + 300
    res = []
    for dst in CLIENTS:
        if dst == n:
            continue
        path = os.path.join(PERF_DIR, f"{n}-{dst}.json")
        while time.time() < deadline and not (os.path.exists(path) and '"end"' in open(path).read()):
            time.sleep(5)
        if not os.path.exists(path):
            t.rec(f"{ctx.phase}.flow.{n}-{dst}", "FAIL", "no iperf3 report")
            continue
        with open(path) as fh:
            doc = json.load(fh)
        if "error" in doc:
            t.rec(f"{ctx.phase}.flow.{n}-{dst}", "FAIL", f"iperf3 said: {doc['error']}")
            continue
        end = doc.get("end", {})
        bps = end.get("sum_received", {}).get("bits_per_second", 0.0)
        retr = end.get("sum_sent", {}).get("retransmits", 0)
        nbytes = end.get("sum_received", {}).get("bytes", 0)
        res.append((n, dst, bps, retr, nbytes))
        t.rec(f"{ctx.phase}.flow.{n}-{dst}", "PASS" if bps > 0 else "FAIL",
              f"{n} -> {dst}: {bps / 1e6:.0f} Mbit/s, {nbytes / 1e9:.1f} GB, {retr} retransmits ({STREAMS} streams, {label(ctx)})")
    ctx.data["perf_res"] = res


def p_doctor(ctx):
    t, n = ctx.t, ctx.node
    if n not in DUTS:
        return
    rc, out = ctx.dut.dmzctl(["doctor", "--json"])
    try:
        code = json.loads(out).get("exit")
    except ValueError:
        code = None
    t.rec(f"{ctx.phase}.doctor.{n}", "PASS" if code in (0, 1) else "FAIL", f"dmzctl doctor on {n}: exit {code}")


def p_sysctl(ctx):
    """Read back the candidate keys from the DUT (the effective values) and record the family with them (the results file lists this line)."""
    t, n = ctx.t, ctx.node
    vals = {}
    for k in perftune.ALL_KEYS:
        rc, out = L.sh(["sysctl", "-n", k], timeout=20)
        vals[k] = out.strip() if rc == 0 else "?"
    sel = perftune.requested()
    bad = [f"{k}: want {v}, got {vals[k]}" for k, v in perftune.tuning(sel).items() if vals.get(k) != str(v)]
    t.rec(f"{ctx.phase}.sysctl.{n}", "FAIL" if bad else "PASS",
          f"sysctl on {n}: {perftune.readback_line(perftune.label(sel), vals)}" + (f" MISMATCH {bad}" if bad else ""))


def p_irq(ctx):
    t, n = ctx.t, ctx.node
    ok, text = irqtune.apply(irqtune.requested())
    t.rec(f"{ctx.phase}.irq.{n}", "PASS" if ok else "FAIL", f"{n}: {text}")


def blocks_for(phase):
    setup = [b for b in MS.setup_blocks() if b.name not in SETUP_SKIP]
    perf = [
        Block(f"{phase.lower()}-iperf", {n: F.f_iperf_srv for n in CLIENTS}, timeout=180),
        Block(f"{phase.lower()}-sysctl", {n: p_sysctl for n in DUTS}, timeout=120),
        Block(f"{phase.lower()}-irq", {n: p_irq for n in DUTS}, timeout=120),
        Block(f"{phase.lower()}-cpu0", {n: p_cpu0 for n in DUTS + CLIENTS}, timeout=120),
        Block(f"{phase.lower()}-flows", {n: p_flows for n in CLIENTS}, timeout=300),
        Block(f"{phase.lower()}-verify", {n: p_verify for n in CLIENTS}, timeout=FLOW_SECONDS + 900),
        Block(f"{phase.lower()}-cpu1", {n: p_cpu1 for n in DUTS + CLIENTS}, timeout=180),
        Block(f"{phase.lower()}-doctor", {n: p_doctor for n in DUTS}, timeout=300),
    ]
    return setup + perf


def cleanup(node, t):
    if node in DUTS:
        t.rec("cleanup.irq", "PASS", irqtune.restore())
    if node in CLIENTS:
        L.sh("pkill -x iperf3 2>/dev/null; rm -rf " + PERF_DIR, timeout=30)
        t.rec("cleanup.iperf", "PASS", "iperf3 stopped")
    return MS.cleanup(node, t)
