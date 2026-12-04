#!/usr/bin/env python3
"""The suite side of the irtt probes (irttflow.py): servers and fixed-rate UDP probes between the rig's clients, judged per pair. Used by the mesh phase
(M: steady state through every site-to-site tunnel) and the failover phases (F, G: the outage a failover causes). Stdlib only.

A node without an irtt binary SKIPs with the reason (the rig build warns when it could not build irtt); nothing else about a phase depends on it.
"""
import os
import subprocess
import time

import irttflow as F
import suitelib as L

SERVER_LOG = "/var/tmp/irtt-server.log"


def have_irtt(ctx, name):
    if F.binary():
        return True
    ctx.t.rec(name, "SKIP", f"{ctx.node}: no irtt binary (the rig build did not include it)")
    return False


def start_server(ctx, name):
    """irtt server in the background on this client (UDP 2112, every address). One server takes every client."""
    if not have_irtt(ctx, name):
        return
    L.sh("pkill -x irtt 2>/dev/null; sleep 1", timeout=30)
    subprocess.Popen(F.server_cmd(), stdout=open(SERVER_LOG, "w"), stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(2)
    rc, out = L.sh("pgrep -x irtt | wc -l", timeout=10)
    up = int(out.strip() or 0) >= 1
    ctx.t.rec(name, "PASS" if up else "FAIL", f"irtt server on {ctx.node} (udp {F.PORT}): {'running' if up else 'not running: ' + L.sh('tail -3 ' + SERVER_LOG)[1][-200:]}")


def start_probes(ctx, clients, ip, outdir, profile, seconds):
    """One probe from this client to each other client, in the background, the per-packet record in outdir/<src>-<dst>.json. -> the Popen list."""
    n = ctx.node
    os.makedirs(outdir, exist_ok=True)
    procs = []
    for dst in clients:
        if dst == n:
            continue
        out = os.path.join(outdir, f"{n}-{dst}.json")
        if os.path.exists(out):
            os.remove(out)
        procs.append(subprocess.Popen(F.client_cmd(ip[dst], profile, seconds, out, local=ip[n]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      start_new_session=True))
    return procs


def verify(ctx, name_prefix, clients, ip, outdir, profile, limits, wait_s):
    """Wait for each pair's record and judge it against `limits`; one result per pair, the numbers in the detail whether it passes or not."""
    n = ctx.node
    deadline = time.time() + wait_s
    for dst in clients:
        if dst == n:
            continue
        path = os.path.join(outdir, f"{n}-{dst}.json")
        while time.time() < deadline and F.load(path) is None:
            time.sleep(2)
        res = F.analyze(F.load(path) or {}, profile)
        bad = F.judge(res, limits)
        print(f"IRTT {name_prefix}.{n}-{dst} {F.summary(res)}", flush=True)
        ctx.t.rec(f"{name_prefix}.{n}-{dst}", "FAIL" if bad else "PASS",
                  f"{n} -> {dst} ({profile}, {ip[dst]}): {F.summary(res)}" + (f"; over the limit: {'; '.join(bad)}" if bad else ""))


def stop(node=None):
    L.sh("pkill -x irtt 2>/dev/null", timeout=30)
