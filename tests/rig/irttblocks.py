#!/usr/bin/env python3
"""The suite side of the irtt probes (irttflow.py): servers and fixed-rate UDP probes between the rig's clients, judged per pair. Used by the mesh phase
(M: steady state through every site-to-site tunnel), the failover phases (F, G: the outage a failover causes) and, as one stream from a LAN client to the far side
judged after the event, B, E, R, S, W and Z (docs/ci/TESTING.md, "irtt probes"). Stdlib only.

A node without an irtt binary SKIPs with the reason (the rig build warns when it could not build irtt); nothing else about a phase depends on it.
"""
import os
import shlex
import signal
import subprocess
import time

import irttflow as F
import suitelib as L

SERVER_LOG = "/var/tmp/irtt-server.log"
SERVER_UNIT = "rig-irtt"          # the coordinator's server (suite.py coord-start): cliw's main namespace, for every phase whose far side is cliw itself
NS_UNIT = "rig-irtt-ns"           # a server started by a block of a phase, in the fake ISP's namespace (phases W, S, and R/Z on the shared-WAN rig) or in cliw's own
PROBE_UNIT = "rig-irtt-probe"     # a probe that must outlive the CI job that starts it (phase Z: the reboots end the jobs between)
WINDOW = 3600                     # s: the ceiling of a probe that window_end() stops (SIGINT: irtt writes the record of what it has measured so far)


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


def start_probes(ctx, clients, ip, outdir, profile, seconds, ns=None):
    """One probe from this client to each other client, in the background, the per-packet record in outdir/<src>-<dst>.json. -> the Popen list.
    `ns`: run the probe inside that network namespace (the rig-1 LAN client lives in netns lan; `local` is then the address it holds there)."""
    n = ctx.node
    os.makedirs(outdir, exist_ok=True)
    procs = []
    for dst in clients:
        if dst == n:
            continue
        out = os.path.join(outdir, f"{n}-{dst}.json")
        if os.path.exists(out):
            os.remove(out)
        cmd = F.client_cmd(ip[dst], profile, seconds, out, local=ip[n])
        if ns:
            cmd = ["ip", "netns", "exec", ns] + cmd
        try:                                 # kept: a probe that leaves no record says why in verify (rig-sa run 1443: three records missing, no cause)
            err = open(out + ".err", "w")
        except OSError:
            err = None
        procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err or subprocess.DEVNULL, start_new_session=True))
        if err:
            err.close()
    return procs


def verify(ctx, name_prefix, clients, ip, outdir, profile, limits, wait_s, tag=None):
    """Wait for each pair's record and judge it against `limits`; one result per pair, the numbers in the detail whether it passes or not.
    `tag` is the id the `IRTT` job-log line carries (default name_prefix; Tests.rec adds the phase to the result id by itself, the log line has to say it)."""
    n = ctx.node
    deadline = time.time() + wait_s
    for dst in clients:
        if dst == n:
            continue
        path = os.path.join(outdir, f"{n}-{dst}.json")
        while time.time() < deadline and F.load(path) is None:
            time.sleep(2)
        if F.load(path) is None:
            try:
                why = open(path + ".err").read().strip()
            except OSError:
                why = "(no stderr file: the probe was not started here, or ran as a unit)"
            print(f"IRTT {tag or name_prefix}.{n}-{dst} no record; the probe said: {why[-400:] or '(nothing)'}", flush=True)
        res = F.analyze(F.load(path) or {}, profile)
        bad = F.judge(res, limits)
        print(f"IRTT {tag or name_prefix}.{n}-{dst} {F.summary(res)}", flush=True)
        if len(res.get("outages") or []) > 6:      # F.summary lists six; a long window (a soak with failovers) has more
            print(f"IRTT {tag or name_prefix}.{n}-{dst} all outages: " + ", ".join(f"{o['ms']:.0f} ms at {o['start_s']:.0f} s" for o in res["outages"]), flush=True)
        ctx.t.rec(f"{name_prefix}.{n}-{dst}", "FAIL" if bad else "PASS",
                  f"{n} -> {dst} ({profile}, {ip[dst]}): {F.summary(res)}" + (f"; over the limit: {'; '.join(bad)}" if bad else ""))


def coord_server():
    """cliw (suite.py coord-start): irtt server as a transient unit, so it outlives the job and serves every phase. -> (ok or None when there is no binary, detail)."""
    if not F.binary():
        return None, "no irtt binary (the rig build did not include it)"
    return L.systemd_run(SERVER_UNIT, " ".join(shlex.quote(c) for c in F.server_cmd()))


def ns_server(ctx, name, ns=None):
    """A server unit started by a phase block, in the network namespace `ns` (the fake ISP's) or the main one; it stays until its cleanup (stop_units)."""
    if not have_irtt(ctx, name):
        return
    ok, out = L.systemd_run(NS_UNIT, " ".join(shlex.quote(c) for c in F.server_cmd()), ns=ns)
    ctx.t.rec(name, "PASS" if ok else "FAIL", f"irtt server unit {NS_UNIT} on {ctx.node}{' in netns ' + ns if ns else ''} (udp {F.PORT}): {'running' if ok else out[-200:]}")


def window_start(ctx, key, name, clients, ip, outdir, profile="voice", ns=None, seconds=WINDOW):
    """A probe that spans an event of unknown length: started here, stopped and judged by window_end(). -> True when it runs."""
    if not have_irtt(ctx, name):
        return False
    ctx.data[key] = start_probes(ctx, clients, ip, outdir, profile, seconds, ns=ns)
    return True


def end_probes(procs, grace=30):
    """SIGINT to each probe (irtt ends the test and writes the record of the packets so far), then wait for it."""
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    for p in procs:
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass


def window_end(ctx, key, name_prefix, clients, ip, outdir, profile, limits, tag=None, wait_s=60):
    """Stop the window's probes and judge them (verify). Nothing when window_start did not start any."""
    procs = ctx.data.pop(key, None)
    if procs is None:
        return
    end_probes(procs)
    verify(ctx, name_prefix, clients, ip, outdir, profile, limits, wait_s, tag=tag)


def unit_probe_start(src, dst, profile, outfile, ns=None, seconds=WINDOW):
    """The same probe as a transient unit (it survives the job that started it). -> (ok, detail)."""
    os.makedirs(os.path.dirname(outfile), exist_ok=True)
    if os.path.exists(outfile):
        os.remove(outfile)
    return L.systemd_run(PROBE_UNIT, " ".join(shlex.quote(c) for c in F.client_cmd(dst, profile, seconds, outfile, local=src)), ns=ns)


def unit_probe_end(grace=30):
    """SIGINT to the unit's probe and wait until the unit is gone (the record is written by then)."""
    L.sh(f"systemctl kill -s INT {PROBE_UNIT}.service 2>/dev/null")
    end = time.time() + grace
    while time.time() < end and L.sh(f"systemctl is-active {PROBE_UNIT}.service")[1].strip() == "active":
        time.sleep(1)


def stop_units():
    """Phase cleanup on a node that ran a probe unit or a block's server: they go (the coordinator's server stays until coord-stop)."""
    L.sh(f"systemctl stop {PROBE_UNIT}.service {NS_UNIT}.service 2>/dev/null; systemctl reset-failed {PROBE_UNIT}.service {NS_UNIT}.service 2>/dev/null", timeout=30)


def stop(node=None):
    L.sh("pkill -x irtt 2>/dev/null", timeout=30)
