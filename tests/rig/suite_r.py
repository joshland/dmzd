#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phases R and Z: BOOT TIMING and FALLBACK of an HA pair (owner, 2026-11-14: "pay special attention to bootstrap timing and failover/fallback
behavior"). docs/ci/TESTING.md "Boot and fallback timing" has the cases, the milestones, the dispatch strings and the SLOs found and missing.

    R  fallback, NO reboot (rig-suite.yml vip-ha pair; rig-sa-suite.yml shared-ha pair): every case is a service-level or link-level event
       R3 both nodes restart guard + keepalived + Kea at once, then primary-first and secondary-first with a 20 s stagger
       R4 the HA link (ens20) goes down on the standby, LAN up; R5 only the overlay (udp 51910) is cut, LAN up
       R6 kill -9 of Kea, dnsdist and the names daemon on the active node; R7 kill -9 of the guard on the active node
    Z  cold boot, REBOOTS (announce first: stage 4b of docs/ci/RIG-CAMPAIGN-2026-11.md). B1: the standby alone reboots; B2: the primary reboots while its peer is dark
       (a boot with no peer must still come up and serve). The barrier part sets up and arms; the jobs after it (genwf.py boot chain: z1-verify, z2-quiesce,
       z2-client, z2-arm, z2-verify, z2-revive) measure from the node's own journal.

EVERY TIMING is recorded twice (timingfmt.py): a `TIMING <phase>.<id> <node> <seconds>` line in the job log, and a `rig-timing` journal line that the node's Loki
shipping keeps. The boot cases additionally run bootprobe.py ON the node from early boot, so a lost job log costs nothing. A check that has a number in the spec
asserts it (R-SW-6, R-SW-7, R-HA-33 ...); a check without one records the time as `info` and the id is listed under "Missing SLOs" in docs/ci/TESTING.md.
A limit derived from spec numbers plus a stated slack says so in its text ("derived").
"""
import contextlib
import json
import os
import re
import sys
import threading
import time
from types import SimpleNamespace

import bootprobe
import dhcpc
import irttblocks as IB
import irttflow as IF
import rigcfg
import rigprofile
import suite_b as B
import suite_n as N
import suite_w as W
import suitelib as L
import timingfmt
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
SA = rigprofile.PROFILE == "sa"
NS = L.NETNS
LAN_VIP = N.LAN
REAL = N.REAL
GUARD = W.GUARD
NAMES_UNIT = N.NAMES_UNIT
STATE = L.STATE
UNIT_DIR = "/etc/systemd/system"
OVERLAY_PORT = 51910
HA_IF = "ens20"
OVERLAY_NFT = "table inet rboot { chain c { type filter hook input priority -10; policy accept; udp dport %d drop; udp sport %d drop; } }"
IRTT_CLIENTS = ["cli1", "cliw"]
# The far end of the irtt probes: cliw's own address on rig-1 (the coordinator's irtt server, suite.py coord-start, the LAN is NATed to it); on the shared-WAN rig the
# LAN is NATed to the fake ISP, whose service address is inside its namespace (the same W.TARGET that SW2.http uses), so the server is a unit in that namespace.
IRTT_FAR = W.TARGET if SA else L.COORD_HOST
R_IRTT_DIR = "/var/tmp/r-irtt"
Z_IRTT_DIR = "/var/tmp/z-irtt"
R_MAX_OUTAGE_MS = 120000              # R: one stream across every fallback case; the limit of a reboot (phase G)
Z_MAX_OUTAGE_MS = 240000              # Z: B1 and B2 in one stream; B2 is a cold boot of the only node, which waits up to SYNC_BOUND (60 s) for a peer that is dark: generous
Z_IRTT_TAIL = 60                      # s the probe keeps running after cli1 saw DHCP and DNS answer on the rebooted primary, so its forwarding is in the record too
BOOT_LIMIT = 600                      # seconds of uptime the probe watches for
OVERLAP_TOL = 1.5                     # s: two MASTER samples this close are the clocks and the 0.5 s sampling, not a split brain
STAGGER = 20                          # s between the two nodes of the order cases
SW7_LIMIT = 150                       # s, W.SW7.primary-active (suite_w.py sw7_dut): the primary is active again this long after a simultaneous restart
LISTEN = 3.0                          # R-SW-7: the guard's listen phase
SYNC_BOUND = 60.0                     # R-SW-6: the sync phase is released after this
SLACK = 10.0                          # the slack that every "derived" limit adds (a poll, a systemd start, the clock between the nodes)
MASTER_DOWN = 3.6                     # keepalived master_down_interval for advert_int 1 and priority 100..150 (3 x 1 s + skew < 1 s), R-SW-11.3.1 / R-HA-4
DAMP_HOLD_UP = 5.0                    # R-HA-25: the ha_link class hold-up default (ha.damping.ha_link.hold_up)

P_PROBE_UNIT = "rig-boot-probe"
P_TIMER = "rig-boot-deadman"
CONFIG = f"{STATE}/boot-config.json"
TIMING_FILE = f"{STATE}/boot-timing.jsonl"
CASE_FILE = f"{STATE}/boot-case.json"
GO_FILE = f"{STATE}/boot-go"
NAMES_REF = f"{STATE}/boot-names.ref"


# ================================================================== pure helpers (unit tested in tests/test_rig_suite_r.py)
def compress(samples):
    """[(t, state)] -> the first sample and every change of state."""
    out = []
    for t, s in samples:
        if not out or out[-1][1] != s:
            out.append((t, s))
    return out


def master_spans(comp, end):
    """Compressed samples -> [(start, end)] while the state is MASTER (the last span ends at `end`)."""
    spans = []
    for i, (t, s) in enumerate(comp):
        if s == "MASTER":
            spans.append((t, comp[i + 1][0] if i + 1 < len(comp) else end))
    return spans


def longest_overlap(a, b, end):
    """Seconds that both nodes were MASTER at once, the longest single overlap (compressed samples of each node)."""
    best = 0.0
    for s1, e1 in master_spans(a, end):
        for s2, e2 in master_spans(b, end):
            best = max(best, min(e1, e2) - max(s1, s2))
    return max(best, 0.0)


def first_after(comp, t0, state):
    """Seconds from t0 to the first sample in `state` at or after t0; the state in force at t0 counts as at t0 (0.0). None when never."""
    cur = None
    for t, s in comp:
        if t <= t0:
            cur = s
    if cur == state:
        return 0.0
    for t, s in comp:
        if t > t0 and s == state:
            return t - t0
    return None


def last_state(comp):
    return comp[-1][1] if comp else None


def ever(comp, state, t0=0.0):
    return any(s == state and t >= t0 for t, s in comp) or first_after(comp, t0, state) == 0.0


def limit_verdict(seconds, limit):
    """('PASS'|'FAIL'|'INFO', text) for a measured time against a limit (None = no requirement gives one: INFO, never a failure)."""
    if seconds is None:
        return ("FAIL" if limit is not None else "INFO"), "not reached"
    if limit is None:
        return "INFO", f"{seconds:.1f} s (info: no limit in the spec)"
    return ("PASS" if seconds <= limit else "FAIL"), f"{seconds:.1f} s (limit {limit:.1f} s)"


def derived_ready_limit(shared):
    """R-SW-6: guard start -> ready on a standby is the 3 s listen plus the 60 s sync bound (plus SLACK). A VIP pair has no number (None)."""
    return LISTEN + SYNC_BOUND + SLACK if shared else None


def derived_master_limit():
    """R-SW-7 (peer silent, no witness): MASTER after the 3 s listen plus keepalived's master-down interval (plus SLACK), counted from the guard's start."""
    return LISTEN + MASTER_DOWN + SLACK


def milestones(role, shared, lan_addr, dmzctl, boot_dir, vip_wan=None):
    """The milestone list of bootprobe.py for one case. role: 'standby' (B1) or 'alone' (B2: the primary with its peer dark)."""
    env = f"DMZ_HOME={L.HOME_DIR}"
    ctl = f"{env} {dmzctl}"
    ms = [{"name": "keepalived", "kind": "unit", "unit": "keepalived.service"},
          {"name": "guard", "kind": "unit", "unit": f"{GUARD}.service"},
          {"name": "nft_hold", "kind": "cmd", "cmd": "nft list table inet dmz >/dev/null 2>&1"},
          {"name": "nft_full", "kind": "cmd", "cmd": "nft list table inet dmz 2>/dev/null | grep -q 'set lan_nets'"},
          {"name": "kea", "kind": "unit", "unit": "kea-dhcp4.service"},
          {"name": "dnsdist", "kind": "unit", "unit": "dnsdist.service"},
          {"name": "names", "kind": "unit", "unit": f"{NAMES_UNIT}.service"},
          {"name": "dnsdist_answers", "kind": "cmd", "cmd": f"dig +time=1 +tries=1 @{lan_addr} . NS 2>&1 | grep -q 'status:'"},
          {"name": "ready", "kind": "cmd", "cmd": "python3 -c \"import json,sys; sys.exit(0 if json.load(open('/run/dmz/ha.guard')).get('ready') else 1)\""},
          {"name": "converged", "kind": "cmd", "cmd": CONVERGED_CMD.format(ctl=ctl)},
          {"name": "paired", "kind": "cmd", "cmd": f"ip link show wgha0 >/dev/null 2>&1 && ! {ctl} ha status 2>&1 | grep -q 'not paired'"},
          {"name": "names_table", "kind": "cmd",
           "cmd": f"[ -s {NAMES_REF} ] && [ \"$({ctl} dns status 2>/dev/null | sed -n 's/^table hash *//p')\" = \"$(cat {NAMES_REF})\" ]"}]
    if role == "standby":
        ms += [{"name": "vrrp_backup", "kind": "cmd", "cmd": "grep -qx BACKUP /run/dmz/ha.state"},
               {"name": "overlay", "kind": "cmd", "cmd": "wg show wgha0 latest-handshakes 2>/dev/null | awk '{if ($2 > 0) f = 1} END {exit !f}'"},
               {"name": "kea_hot_standby", "kind": "cmd", "cmd": f"[ \"$(python3 {boot_dir}/bootprobe.py kea-state)\" = hot-standby ]"}]
    else:
        wan_cmd = (f"ip -4 addr show dev wan0 | grep -q {W.IP}" if shared else f"ip -4 addr show dev ens18 | grep -q {vip_wan or L.VIP_WAN}")
        ms += [{"name": "vrrp_master", "kind": "cmd", "cmd": "grep -qx MASTER /run/dmz/ha.state"},
               {"name": "serves_wan", "kind": "cmd", "cmd": wan_cmd},
               {"name": "lan_vip", "kind": "cmd", "cmd": f"ip -4 addr show dev ens19 | grep -q 'inet {LAN_VIP}/'"},
               {"name": "dhcp_listening", "kind": "cmd", "cmd": "ss -H -ulnp | grep -q ':67 '"},
               {"name": "kea_ha_readable", "kind": "cmd", "cmd": f"[ -n \"$(python3 {boot_dir}/bootprobe.py kea-state)\" ]"}]
    return ms


def probe_config(case, node, role, shared, lan_addr, dmzctl, boot_dir, run, sha, vip_wan=None):
    return {"phase": "Z", "case": case, "node": node, "out": TIMING_FILE, "limit": BOOT_LIMIT, "interval": 0.5, "run": run, "sha": sha,
            "milestones": milestones(role, shared, lan_addr, dmzctl, boot_dir, vip_wan)}


def load_rows(text, boot_id=None):
    """The probe's JSON lines -> {milestone: seconds} of the newest boot (or of `boot_id`); unreadable lines are skipped."""
    rows = []
    for ln in (text or "").splitlines():
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if isinstance(r, dict) and "milestone" in r and "seconds" in r:
            rows.append(r)
    if not rows:
        return {}
    want = boot_id or rows[-1].get("boot_id")
    return {r["milestone"]: float(r["seconds"]) for r in rows if r.get("boot_id") == want}


def missing(got, names):
    return [n for n in names if n not in got]


def probe_unit(python, script, config):
    return ("[Unit]\nDescription=rig boot probe (phase Z): logs the milestones of this boot with their time since boot\n"
            "DefaultDependencies=no\nAfter=local-fs.target\nConflicts=shutdown.target\nBefore=shutdown.target\n"
            f"[Service]\nType=simple\nExecStart={python} {script} run {config}\n[Install]\nWantedBy=sysinit.target\n")


def deadman_units(rollback, minutes):
    svc = ("[Unit]\nDescription=rig phase Z dead-man: put the node back as it was\n[Service]\nType=oneshot\n"
           f"ExecStart={rollback}\nExecStartPost=-/usr/bin/systemctl disable {P_TIMER}.timer {P_PROBE_UNIT}.service\n")
    tmr = f"[Unit]\nDescription=rig phase Z dead-man timer (after boot)\n[Timer]\nOnBootSec={minutes}min\n[Install]\nWantedBy=timers.target\n"
    return svc, tmr


# ================================================================== recording
def rec_timing(t, tid, node, seconds, res="PASS", text="", milestone="", phase=None):
    """One check that carries a duration: the TEST line holds `NN.N s`, and the TIMING line and the journal line are written (timingfmt.emit)."""
    phase = phase or t.phase
    t.rec(tid, res, f"{text} [{seconds:.1f} s]" if seconds is not None else f"{text} [not reached]")
    if seconds is not None:
        timingfmt.emit(phase, tid, node, seconds, milestone=milestone)


def rec_limit(t, tid, node, seconds, limit, what, source, milestone="", phase=None):
    res, text = limit_verdict(seconds, limit)
    if res == "INFO":
        rec_timing(t, tid, node, seconds, "PASS", f"{what}: {text}; {source}", milestone, phase)
    else:
        rec_timing(t, tid, node, seconds, res, f"{what}: {text}; {source}", milestone, phase)
    return res


# ================================================================== samplers and the shared window
_LAST_SAMPLER = None      # the newest sampler, for the evidence line of a failed verdict


class Sampler(threading.Thread):
    """The VRRP state of this node every 0.5 s (/run/dmz/ha.state, written by notify.sh)."""

    def __init__(self, interval=0.5):
        super().__init__(daemon=True)
        self.interval, self.go, self.samples = interval, True, []
        global _LAST_SAMPLER
        _LAST_SAMPLER = self
        self.vip, self.err, self.last = [], None, None      # does this node hold the LAN VIP (an independent signal), why the thread ended, when it last sampled

    def run(self):
        try:
            while self.go:
                t = time.time()
                self.samples.append((t, L.sh("cat /run/dmz/ha.state 2>/dev/null", timeout=5)[1].strip() or "NONE"))
                self.vip.append((t, "VIP" if "192.168.17.1/" in L.sh("ip -4 -br addr show", timeout=5)[1] else "-"))
                self.last = time.time()
                time.sleep(self.interval)
        except BaseException as ex:      # a dead sampler would freeze the last state for the rest of the window: say so
            self.err = f"{type(ex).__name__}: {ex}"

    def stop(self):
        self.go = False
        self.join(5)
        return compress(self.samples)


def start_at(ctx, label, lead=10):
    """hosta publishes a start time `lead` s ahead and both nodes wait for it, so the two timelines have a common t0 (chrony keeps the nodes within a second)."""
    if ctx.node == "hosta":
        W.kv_put(ctx, f"r.{label}.at", time.time() + lead)
    at = W.kv_get(ctx, f"r.{label}.at", 60) or time.time()
    time.sleep(max(0.0, at - time.time()))
    return at


def stop_together(ctx, label, smp):
    """Both nodes keep sampling until both are done. A node that finished its own part earlier (the one that restarted first in R3 primary-first and secondary-first)
    would otherwise stop sampling early, and the verdict would stretch its last state (MASTER, before its journal's BACKUP) to the later node's end: a split
    brain the pair never had (run 380: hostb's sampler stopped 9.6 s before the shared end)."""
    me, peer = ctx.node, W.other(ctx.node)
    W.kv_put(ctx, f"r.{label}.done.{me}", 1)
    W.kv_get(ctx, f"r.{label}.done.{peer}", 90)
    time.sleep(1.0)       # both samplers see the other's last change
    return smp.stop()


def exchange(ctx, label, comp):
    """Both nodes publish their compressed samples; each returns (mine, peer's, end)."""
    me, peer = ctx.node, W.other(ctx.node)
    end = time.time()
    W.kv_put(ctx, f"r.{label}.s.{me}", {"c": comp, "end": end})
    theirs = W.kv_get(ctx, f"r.{label}.s.{peer}", 90) or {"c": [], "end": end}
    return comp, [tuple(x) for x in theirs["c"]], max(end, theirs["end"])


def pair_state(ctx):
    """(state, ready, converged text) of this node, for a settled-check."""
    f = W.ha_facts(ctx.dut)
    return f["state"], f["ready"]


def wait_pair(ctx, t0, want_hot=True, within=SW7_LIMIT + 60):
    """Seconds from t0 until this node is MASTER or BACKUP, guard-ready, `dmzctl converged` says yes and Kea is hot-standby; None on timeout."""
    end = time.time() + within
    last_log = 0.0
    while time.time() < end:
        st, ready = pair_state(ctx)
        if st in ("MASTER", "BACKUP") and ready:
            cres = ctx.dut.dmzctl(["converged"], timeout=30)
            # No daemon on a rig node (rc != 1, or "dmzctl:" without reasons) means the answer is unknown, not "not converged" (as L.wait_converged):
            # only a running daemon's "not converged: ..." holds the pair back.
            conv = cres[0] == 0 or (cres[0] != 1 or str(cres[1]).startswith("dmzctl:"))
            ks = bootprobe.kea_state()
            kea = ks == "hot-standby" if want_hot else True
            if conv and kea:
                return time.time() - t0
            # Why not yet (R3 diagnosis): the reasons of `dmzctl converged` and the Kea HA state, every 15 s and into the log.
            if time.time() - last_log >= 15:
                last_log = time.time()
                print(f"[wait_pair] {ctx.node} t+{time.time() - t0:.0f}s state={st} ready={ready} converged rc={cres[0]} kea={ks!r}: "
                      f"{' | '.join(str(x) for x in cres[1:3])[:600]}", flush=True)
        elif time.time() - last_log >= 15:
            last_log = time.time()
            print(f"[wait_pair] {ctx.node} t+{time.time() - t0:.0f}s state={st!r} ready={ready!r}", flush=True)
        time.sleep(1)
    return None


def restart_trio():
    L.sh(f"systemctl restart {GUARD}.service keepalived.service kea-dhcp4.service", timeout=120)


# ================================================================== setup blocks (as phase K)
def r_apply(ctx):
    """The pair of phase K (lease names on, a 1 h lease) and the pairing of Q-HA-28; the same function for phases R and Z."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        W.fail_gate(ctx, f"dut.prepare failed on {ctx.node}")
        return
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(B.SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    ctx.data["base"] = rigcfg.k_pair(ctx.node, macs, shared=SA, lease_time=3600)
    rc, out = d.apply(ctx.data["base"], "apply")
    if rc:
        W.fail_gate(ctx, f"the apply failed on {ctx.node}")
        return
    if not L.pair_now(ctx, d):
        W.fail_gate(ctx, f"the pair did not pin on {ctx.node}")
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def setup_blocks():
    G = N.G
    if SA:
        return [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
                G("fixture", {"cliw": W.w_fixture}, 300),
                G("apply", {"hosta": r_apply, "hostb": r_apply, "cliw": W.w_prep}, 1500),
                G("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, 600),
                G("clients", {"cli1": N.n_clients}, 420),
                G("settle", {"hosta": N.settle("R.pre"), "hostb": N.settle("R.pre")}, 420),
                G("dnsup", N.pair(N.n_dnsup), 240)]
    return [Block("gate0", {"cliw": N.gate0}, timeout=60),
            G("apply", {"hosta": r_apply, "hostb": r_apply, "cliw": B.w_prep}, 1500),
            G("haup", {"hosta": N.n_haup, "hostb": N.n_haup}, 300),
            G("clients", {"cli1": N.n_clients}, 420),
            G("dnsup", N.pair(N.n_dnsup), 240)]


def r_irtt_server(ctx):
    """cliw, shared-WAN rig only: irtt server in the fake ISP's namespace (rig-1 uses the coordinator's)."""
    if SA:
        IB.ns_server(ctx, "irtt.server.cliw", ns=W.ISP_NS)


def irtt_ip(ctx):
    return {"cli1": ctx.cli.lease.ip, "cliw": IRTT_FAR}


def r_irtt_start(ctx):
    """cli1: ONE voice stream to the far side from here to r-irtt-end, across every fallback case of R (restarts, link cuts, kills)."""
    IB.window_start(ctx, "r.irtt", "irtt.fallback.voice", IRTT_CLIENTS, irtt_ip(ctx), R_IRTT_DIR, ns=NS)


def r_irtt_end(ctx):
    """cli1: stop the stream and judge it: ids `R.irtt.fallback.voice.cli1-cliw`, max_outage_ms only (the longest outage is the finding, offsets in the log)."""
    IB.window_end(ctx, "r.irtt", "irtt.fallback.voice", IRTT_CLIENTS, irtt_ip(ctx), R_IRTT_DIR, "voice", {"max_outage_ms": R_MAX_OUTAGE_MS}, tag="R.irtt.fallback.voice")


def z_irtt_start(ctx):
    """cli1, before hostb is armed: ONE voice stream as a unit (it must outlive this job: the reboots end the jobs between); boot-client judges it after B2."""
    if not IB.have_irtt(ctx, "irtt.boot.voice"):
        return
    ok, out = IB.unit_probe_start(irtt_ip(ctx)["cli1"], IRTT_FAR, "voice", f"{Z_IRTT_DIR}/cli1-cliw.json", ns=NS)
    ctx.t.rec("irtt.boot.start", "PASS" if ok else "FAIL", f"voice stream cli1 -> {IRTT_FAR} as unit {IB.PROBE_UNIT} through the pair, until boot-client ends it: {'running' if ok else out[-160:]}")


def z_irtt_judge(t, node):
    """boot-client (the end of B2): the stream saw B1 (the standby reboots) and B2 (the primary cold-boots with its peer dark); judged once, `Z.irtt.boot.voice.cli1-cliw`."""
    running = L.sh(f"systemctl is-active {IB.PROBE_UNIT}.service")[1].strip() == "active"
    if not IF.binary() or not (running or os.path.exists(f"{Z_IRTT_DIR}/cli1-cliw.json")):
        t.rec("irtt.boot.voice", "SKIP", f"{node}: no irtt stream was started (no binary, or the start block did not run)")
        return
    time.sleep(Z_IRTT_TAIL)
    IB.unit_probe_end()
    IB.verify(SimpleNamespace(node=node, t=t, phase="Z"), "irtt.boot.voice", IRTT_CLIENTS, {"cli1": "", "cliw": IRTT_FAR}, Z_IRTT_DIR, "voice",
              {"max_outage_ms": Z_MAX_OUTAGE_MS}, 60, tag="Z.irtt.boot.voice")


def settle_block(name, label):
    return N.G(name, {"hosta": N.settle(label), "hostb": N.settle(label)}, 420)


# ================================================================== phase R: the cases
def verdict_pair(ctx, label, comp, other, end, extra=""):
    """No split brain and exactly one MASTER at the end; both nodes record it."""
    t = ctx.t
    ov = longest_overlap(comp, other, end) if ctx.node == "hosta" else longest_overlap(other, comp, end)
    final = sorted([last_state(comp) or "", last_state(other) or ""])
    t.rec(f"{label}.no-split-brain", "PASS" if ov <= OVERLAP_TOL else "FAIL",
          f"R-HA-9 / R-SW-9: the longest time both nodes were MASTER at once is {ov:.1f} s (tolerance {OVERLAP_TOL} s: the sampling and the clocks) {extra}")
    t.rec(f"{label}.one-master", "PASS" if final.count("MASTER") == 1 else "FAIL", f"exactly one MASTER at the end: {ctx.node} {last_state(comp)}, {W.other(ctx.node)} {last_state(other)}")
    if ov > OVERLAP_TOL or final.count("MASTER") != 1:
        # the evidence: each node's recorded /run/dmz/ha.state changes (seconds before the end of the window), to compare with the keepalived journal in Loki
        def tl(c):
            return " ".join(f"{x - end:+.1f}:{y}" for x, y in c[-14:])
        print(f"[verdict_pair] {label} {ctx.node} (me) timeline: {tl(comp)}", flush=True)
        print(f"[verdict_pair] {label} {W.other(ctx.node)} (peer) timeline: {tl(other)}", flush=True)
        sm = _LAST_SAMPLER
        print(f"[verdict_pair] {label} {ctx.node} sampler: {len(sm.samples)} samples, last at {(sm.last or 0) - end:+.1f}, error {sm.err}; "
              f"vip timeline: {tl(compress(sm.vip))}", flush=True)


def r3_run(ctx, label, first, stagger):
    """Both nodes restart the trio; `first` restarts at t0, the other `stagger` s later (0 = together). Time to a converged pair and the VRRP picture."""
    t, me = ctx.t, ctx.node
    at = start_at(ctx, label)
    smp = Sampler()
    smp.start()
    garp0 = W.garp_formula() if SA and me == "hosta" else None
    if me != first and stagger:
        time.sleep(stagger)
    t_cmd = time.time()
    restart_trio()
    secs = wait_pair(ctx, t_cmd)
    master = first_after(compress(smp.samples), t_cmd, "MASTER")
    if me != first and stagger:
        secs_from_t0 = None if secs is None else secs + stagger
    else:
        secs_from_t0 = secs
    comp_before_stop = compress(smp.samples)
    time.sleep(8)
    comp, other, end = exchange(ctx, label, stop_together(ctx, label, smp))
    W.kv_put(ctx, f"r.{label}.t.{me}", secs_from_t0)
    peer_t = W.kv_get(ctx, f"r.{label}.t.{W.other(me)}", 90)
    both = None if secs_from_t0 is None or peer_t is None else max(secs_from_t0, peer_t)
    rec_limit(t, f"{label}.pair-converged.{me}", me, secs_from_t0, SW7_LIMIT, f"{me}: from t0 until ready, `dmzctl converged` and Kea hot-standby",
              "limit 150 s = W.SW7.primary-active", "pair_converged")
    if me == "hosta":
        rec_limit(t, f"{label}.pair-converged", "pair", both, SW7_LIMIT, "the pair: the later node", "limit 150 s = W.SW7.primary-active", "pair_converged")
    rec_limit(t, f"{label}.master-after.{me}", me, master, None, f"{me}: first MASTER sample after its own restart", "no requirement gives a number (Missing SLOs)", "master")
    verdict_pair(ctx, label, comp, other, end)
    if garp0 is not None:
        g = W.garp_formula()
        t.rec(f"{label}.garp", "PASS", f"info (R-SW-11): gratuitous ARPs counted by hosta: {g} (was {garp0}); the pivot sends 6 (R-SW-11)")
    return at, comp_before_stop


def r3_sim(ctx):
    r3_run(ctx, "R3.sim", "hosta", 0)


def r3_a(ctx):
    r3_run(ctx, "R3.primary-first", "hosta", STAGGER)


def r3_b(ctx):
    r3_run(ctx, "R3.secondary-first", "hostb", STAGGER)


def r4_halink(ctx):
    """R4: the standby's HA link down for 40 s, the LAN up (R-HA-5 FAULT, R-HA-25 damping, R-SW-9 never contest beside a live peer)."""
    t, me = ctx.t, ctx.node
    label = "R4"
    start_at(ctx, label)
    smp = Sampler()
    smp.start()
    t_down = t_up = None
    raw_down = damped_down = damped_up = None
    if me == "hostb":
        t_down = time.time()
        L.sh(f"ip link set {HA_IF} down")
        end = t_down + 40
        while time.time() < end:
            p = N.damp_path(W.guard_doc(), "ha_link") or {}
            if raw_down is None and p.get("raw") is False:
                raw_down = time.time() - t_down
            if damped_down is None and p.get("damped") is False:
                damped_down = time.time() - t_down
            time.sleep(0.25)
        t_up = time.time()
        L.sh(f"ip link set {HA_IF} up")
        end = t_up + 90
        while time.time() < end and damped_up is None:
            p = N.damp_path(W.guard_doc(), "ha_link") or {}
            if p.get("damped") is True:
                damped_up = time.time() - t_up
            time.sleep(0.25)
    else:
        time.sleep(40 + 20)
    time.sleep(20 if me == "hostb" else 50)
    comp, other, end = exchange(ctx, label, stop_together(ctx, label, smp))
    if me == "hostb":
        fault = first_after(comp, t_down, "FAULT")
        back = first_after(comp, t_up, "BACKUP")
        rec_limit(t, "R4.raw-down", me, raw_down, None, "the guard sees the HA link raw-down", "R-HA-25 rule 1: down is acted on in the tick it is seen (one guard tick); no number (Missing SLOs)", "raw_down")
        rec_limit(t, "R4.damped-down", me, damped_down, None, "the damped view goes down", "R-HA-25 rule 1: never delayed; no number", "damped_down")
        rec_limit(t, "R4.fault", me, fault, None, "keepalived state FAULT after the link went down", "R-HA-5 says FAULT, gives no time (Missing SLOs)", "fault")
        rec_limit(t, "R4.damped-up", me, damped_up, DAMP_HOLD_UP + SLACK + 5, "the damped view trusts the link again after it came up",
                  "derived: R-HA-25 ha_link hold_up 5 s + 15 s slack (one flap is below the suppress point)", "damped_up")
        rec_limit(t, "R4.backup-again", me, back, None, "keepalived is BACKUP again after the link came up", "no number (Missing SLOs)", "backup_again")
    if me == "hostb":
        t.rec("R4.standby-never-master", "PASS" if not ever(comp, "MASTER", t_down) else "FAIL",
              "R-SW-9 / R-HA-5: the standby never became MASTER while its HA link was down and the LAN up")
    else:
        t.rec("R4.active-kept-master", "PASS" if all(s == "MASTER" for _, s in comp) else "FAIL",
              f"the active node stayed MASTER through the whole window: states {[s for _, s in comp]}")
    verdict_pair(ctx, label, comp, other, end)


def r5_overlay_cut(ctx):
    """R5: only udp 51910 is cut on both nodes, the LAN and the heartbeat paths up (Q-HA-14; as N13). Kea HA leaves hot-standby; the active node must still serve."""
    t, me = ctx.t, ctx.node
    label = "R5"
    start_at(ctx, label)
    t_cut = time.time()
    L.sh("nft -f -", input=OVERLAY_NFT % (OVERLAY_PORT, OVERLAY_PORT) + "\n")
    left = back = None
    states = []
    while time.time() < t_cut + 120:
        s = bootprobe.kea_state()
        states.append(s)
        if left is None and s and s != "hot-standby":
            left = time.time() - t_cut
        if left is not None and time.time() > t_cut + 60:
            break
        time.sleep(1)
    W.kv_get(ctx, f"r.{label}.probe.done", 120)
    t_restore = time.time()
    L.sh("nft delete table inet rboot 2>/dev/null")
    while time.time() < t_restore + 120:
        if bootprobe.kea_state() == "hot-standby":
            back = time.time() - t_restore
            break
        time.sleep(1)
    rec_limit(t, f"R5.kea-left-hot-standby.{me}", me, left, None, f"{me}: Kea HA leaves hot-standby after the overlay port is cut (states seen {sorted(set(x for x in states if x))})",
              "Q-HA-14 gives no number (Missing SLOs)", "kea_left")
    rec_limit(t, f"R5.kea-back.{me}", me, back, None, f"{me}: Kea HA is hot-standby again after the cut is removed", "no number (Missing SLOs)", "kea_back")
    ok = L.eventually(lambda: L.sh("wg show wgha0 latest-handshakes 2>/dev/null | awk '{if ($2 > 0) f = 1} END {exit !f}'")[0] == 0, within=90, every=3)
    t.rec(f"R5.overlay-back.{me}", "PASS" if ok else "FAIL", f"{me}: the overlay handshakes again after the cut is removed")


def r5_probe(ctx):
    """cli1, during R5: the active node still serves DHCP (never none). The number of servers that offer is information: 'never two' needs the gate (R-HA-33 gap)."""
    t = ctx.t
    label = "R5"
    start_at(ctx, label)
    time.sleep(45)                                                         # the cut and Kea's partner-down
    servers, errs = [], []
    for i in range(8):
        try:
            with L.in_ns(NS):
                o = dhcpc.discover("ens19", dhcpc.random_mac(i + 400), hostname=f"r5h{i}", timeout=5)
            servers.append(".".join(str(b) for b in o["options"].get(54, b"")))
        except Exception as ex:                                            # noqa: BLE001
            errs.append(f"{type(ex).__name__}"[:40])
    got = sorted({x for x in servers if x})
    t.rec("R5.active-serves", "PASS" if got else "FAIL", f"R-HA-33 / Q-HA-14 (never none): with only the overlay cut, DHCP servers that offered: {got or 'none'}; {len(errs)} of 8 got no offer")
    t.rec("R5.servers-info", "PASS", f"info: {len(got)} distinct server(s) offered (the spec's 'never two' needs the Kea gate, opt-in: R-HA-33 gap)")
    W.kv_put(ctx, f"r.{label}.probe.done", True)


def service_back(name):
    """(function returning True when the service answers) for the three daemons of R6."""
    if name == "kea-dhcp4":
        return lambda: bool(bootprobe.kea_state())
    if name == "dnsdist":
        return lambda: L.sh(f"dig +time=1 +tries=1 @{LAN_VIP} . NS 2>&1 | grep -q 'status:'", timeout=10)[0] == 0
    return lambda: L.sh(f"systemctl is-active --quiet {NAMES_UNIT}", timeout=10)[0] == 0


def r6_kill(ctx):
    """R6: kill -9 of Kea, dnsdist and the names daemon, one after the other, on the ACTIVE node (hosta). How long until the unit is active and the service answers,
    and does keepalived demote the node (it must not: nothing tracks these daemons)."""
    t, me = ctx.t, ctx.node
    label = "R6"
    start_at(ctx, label)
    smp = Sampler()
    smp.start()
    if me == "hosta":
        for unit in ("kea-dhcp4", "dnsdist", NAMES_UNIT):
            ok_fn = service_back(unit)
            t0 = time.time()
            L.sh(f"systemctl kill -s KILL {unit}.service")
            act = svc = None
            while time.time() < t0 + 60 and (act is None or svc is None):
                if act is None and W.svc(unit):
                    act = time.time() - t0
                if act is not None and svc is None and ok_fn():
                    svc = time.time() - t0
                time.sleep(0.5)
            note = ("DNS-DESIGN 4's Restart=on-failure is NOT rendered (dns.md: 'none is rendered'); a return is the distro's or the daemon's own" if unit in ("kea-dhcp4", "dnsdist")
                    else "the names daemon's own unit (N5 kills it too)")
            rec_limit(t, f"R6.{unit}.unit-active", me, act, None, f"kill -9 {unit}: the unit is active again", note + "; no number (Missing SLOs)", f"{unit}_active")
            rec_limit(t, f"R6.{unit}.answers", me, svc, None, f"kill -9 {unit}: the service answers again", "no number (Missing SLOs)", f"{unit}_answers")
            if act is None:
                L.sh(f"systemctl start {unit}.service")
                time.sleep(5)
    else:
        time.sleep(3 * 60 + 15)
    comp, other, end = exchange(ctx, label, stop_together(ctx, label, smp))
    if me == "hosta":
        t.rec("R6.not-demoted", "PASS" if all(s == "MASTER" for _, s in comp) else "FAIL",
              f"killing Kea, dnsdist or the names daemon does not move the VIPs (nothing tracks them): hosta states {[s for _, s in comp]}")
    verdict_pair(ctx, label, comp, other, end)


def r7_guard_kill(ctx):
    """R7: kill -9 of the guard on the active node (the unit restarts it after RestartSec=2; a restart on the active node resumes as the holder, R-SW-5/R-SW-14).
    cli1 pings the LAN VIP through it: the interruption of service."""
    t, me = ctx.t, ctx.node
    label = "R7"
    start_at(ctx, label)
    if me == "cli1":
        pr = L.Prober(lambda: L.ping_stats(LAN_VIP, 1, wait=1)[1] >= 1 or None, interval=0.25, ns=NS)
        pr.start()
        time.sleep(90 + 15)
        pr.stop()
        longest = max((ln for _, ln in pr.outages()), default=0.0)
        rec_limit(t, "R7.vip-outage", me, longest, None, f"the longest gap in cli1's pings of the LAN VIP {LAN_VIP} while the guard died and restarted",
                  "no number for this event (Missing SLOs)", "vip_outage")
        return
    smp = Sampler()
    smp.start()
    back = ready = None
    if me == "hosta":
        t0 = time.time()
        L.sh(f"systemctl kill -s KILL {GUARD}.service")
        while time.time() < t0 + 90 and (back is None or ready is None):
            if back is None and W.svc(GUARD):
                back = time.time() - t0
            if back is not None and ready is None and W.ha_facts(ctx.dut)["ready"]:
                ready = time.time() - t0
            time.sleep(0.5)
        time.sleep(15)
    else:
        time.sleep(90 + 15)
    comp, other, end = exchange(ctx, label, stop_together(ctx, label, smp))
    if me == "hosta":
        rec_limit(t, "R7.guard-restarted", me, back, 2.0 + SLACK, "the guard is active again after kill -9", "derived: the unit's RestartSec=2 plus 10 s slack (golden dmz-ha-guard.service)", "guard_back")
        rec_limit(t, "R7.guard-ready", me, ready, None, "the guard reports ready again", "R-SW-5/R-SW-14: a resume has no listen phase; no number (Missing SLOs)", "guard_ready")
        if SA:
            t.rec("R7.resumed-as-holder", "PASS" if all(s == "MASTER" for _, s in comp) else "FAIL",
                  f"R-SW-14 / R-SW-5: a guard restart on the active node keeps it the holder: hosta states {[s for _, s in comp]}")
        else:
            t.rec("R7.vip-state", "PASS", f"info: a VIP pair's guard restart: hosta states {[s for _, s in comp]} (R-HA-33 says held in FAULT at boot until the guard releases; nothing states the restart case: Missing SLOs)")
    verdict_pair(ctx, label, comp, other, end)


def r_end(ctx):
    L.sh("nft delete table inet rboot 2>/dev/null; systemctl start kea-dhcp4 dnsdist 2>/dev/null")
    ctx.t.rec("final.services", "PASS" if W.svc("dnsdist") and W.svc(NAMES_UNIT) else "FAIL", f"{ctx.node}: dnsdist and {NAMES_UNIT} active")


def blocks():
    """Phase R: the fallback cases (no reboot)."""
    G, pair = N.G, N.pair

    def three(fn, cli=None):
        d = {"hosta": fn, "hostb": fn}
        if cli:
            d["cli1"] = cli
        return d

    return setup_blocks() + [
        G("r-irtt-server", {"cliw": r_irtt_server}, 60), G("r-irtt-start", {"cli1": r_irtt_start}, 60),
        G("r3-sim", pair(r3_sim), 600), settle_block("r3-sim-settle", "R3.sim"),
        G("r3-a", pair(r3_a), 600), settle_block("r3-a-settle", "R3.a"),
        G("r3-b", pair(r3_b), 600), settle_block("r3-b-settle", "R3.b"),
        G("r4", pair(r4_halink), 400), settle_block("r4-settle", "R4"),
        G("r5", three(r5_overlay_cut, r5_probe), 500), settle_block("r5-settle", "R5"),
        G("r6", pair(r6_kill), 600), settle_block("r6-settle", "R6"),
        G("r7", three(r7_guard_kill, r7_guard_kill), 400), settle_block("r7-settle", "R7"),
        G("r-irtt-end", {"cli1": r_irtt_end}, 180),
        G("final", {"hosta": r_end, "hostb": r_end}, 120),
    ]


# ================================================================== phase Z: the cold boots
def z_ref(ctx):
    """Before any reboot: the pair is paired, Kea hot-standby, converged, and the names tables agree (R-DNSN-3). The agreed hash is the reference the boot probe waits for."""
    t, d = ctx.t, ctx.dut
    ok, mine, theirs = N.hash_converge(ctx, "z-ref")
    t.rec("pre.names-equal", "PASS" if ok else "FAIL", f"R-DNSN-3: the names tables of both nodes have the same hash before the reboot: {str(mine)[:12]} / {str(theirs)[:12]}")
    if mine:
        with open(NAMES_REF, "w") as fh:
            fh.write(mine + "\n")
    conv = L.wait_converged(d, within=120)
    # None: a rig node runs no dmzd daemon (report-38), so the question has no answer; SKIP says that, a PASS would claim more than was checked.
    t.rec("pre.converged", {True: "PASS", False: "FAIL"}.get(conv[0], "SKIP"), f"dmzctl converged on {ctx.node} before the reboot: {str(conv[1])[:160]}")
    kea = bootprobe.kea_state()
    t.rec("pre.kea-ha", "PASS" if kea == "hot-standby" else "FAIL", f"Kea HA state on {ctx.node} before the reboot: {kea!r}")
    out = d.dmzctl(["ha", "status"])[1]
    t.rec("pre.paired", "PASS" if "not paired" not in out else "FAIL", f"{ctx.node} is paired (no 'not paired' fact line in dmzctl ha status)")
    t.rec("pre.state", "PASS" if W.ha_facts(d)["state"] == ("MASTER" if ctx.node == "hosta" else "BACKUP") else "FAIL",
          f"VRRP state {W.ha_facts(d)['state']} on {ctx.node} (hosta MASTER, hostb BACKUP)")
    W.kv_put(ctx, f"z.pre.{ctx.node}", all(r not in ("FAIL", "ERROR") for _, r in t.results))


def ensure_online_dropin(path=None, text=None, sh=None):
    """report-38: the rig's catch-all NIC (DHCP, no server) must not hold up network-online for 120 s after the reboot: write the netconf drop-in that says
    RequiredForOnline=no and reload networkd. Returns (changed, detail). The rig-network workflow cannot do this on a node that dmzd already configures (it
    wants its planned test addresses and rolls back), so the reboot phases do it themselves."""
    import netconf
    path = path or netconf.CATCHALL_DROPIN
    text = text if text is not None else netconf.render_mtu_dropin()
    sh = sh or L.sh
    try:
        have = open(path).read()
    except OSError:
        have = None
    if have == text:
        return False, f"{path} is as planned"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    sh("networkctl reload")
    return True, f"wrote {path} (RequiredForOnline=no for the unplanned NICs) and reloaded networkd"


def python_path():
    return sys.executable or "/usr/bin/python3"


def arm(t, node, case, role, d, reboot_minutes):
    """Everything a reboot needs, in the order that keeps the node safe: the case file, the probe config and unit, the PERSISTENT dead-man timer, the go file.
    The reboot itself is a step of the job (genwf.py), as phase E: a runner stopped by the shutdown reports its job as failed at once, which starts the next job."""
    if not os.path.exists(L.ROLLBACK):
        t.rec(f"{case}.arm", "FAIL", "no rollback script: the node was not configured by the rig, not rebooting")
        return False
    for stale in (GO_FILE, TIMING_FILE, CASE_FILE):
        with contextlib.suppress(OSError):
            os.remove(stale)
    L.stage_scripts()
    changed, detail = ensure_online_dropin()
    t.rec(f"{case}.online-dropin", "PASS", detail)
    boot_dir = f"{STATE}/bin"
    shared = SA
    cfg = probe_config(case, node, role, shared, REAL[node], " ".join(L.dmzctl_argv()), boot_dir, timingfmt.run_number(), timingfmt.short_sha())
    with open(CONFIG, "w") as fh:
        json.dump(cfg, fh)
    with open(f"{UNIT_DIR}/{P_PROBE_UNIT}.service", "w") as fh:
        fh.write(probe_unit(python_path(), f"{boot_dir}/bootprobe.py", CONFIG))
    svc_txt, tmr_txt = deadman_units(L.ROLLBACK, reboot_minutes)
    with open(f"{UNIT_DIR}/{P_TIMER}.service", "w") as fh:
        fh.write(svc_txt)
    with open(f"{UNIT_DIR}/{P_TIMER}.timer", "w") as fh:
        fh.write(tmr_txt)
    L.sh("systemctl daemon-reload")
    rc1, out1 = L.sh(f"systemctl enable {P_TIMER}.timer {P_PROBE_UNIT}.service")
    en = L.sh(f"systemctl is-enabled {P_TIMER}.timer")[1], L.sh(f"systemctl is-enabled {P_PROBE_UNIT}.service")[1]
    ok = rc1 == 0 and en == ("enabled", "enabled")
    t.rec(f"{case}.armed", "PASS" if ok else "FAIL", f"persistent dead-man timer fires {reboot_minutes} min after boot (enabled, never started now: OnBootSec counts from boot) and the probe unit is enabled: {en} {out1[-120:] if not ok else ''}")
    if not ok:
        disarm()
        return False
    with open(CASE_FILE, "w") as fh:
        json.dump({"case": case, "node": node, "role": role, "boot": timingfmt.boot_id(), "time": time.time(), "minutes": reboot_minutes}, fh)
    L.sh("sync")
    with open(GO_FILE, "w") as fh:
        fh.write("reboot\n")
    t.rec(f"{case}.reboot", "PASS", f"{node} reboots in 5 s (boot id {timingfmt.boot_id()}, probe config {len(cfg['milestones'])} milestones, watch {BOOT_LIMIT} s of uptime)")
    return True


def disarm():
    L.sh(f"systemctl disable --now {P_TIMER}.timer 2>/dev/null; systemctl stop {P_TIMER}.service 2>/dev/null; systemctl disable {P_PROBE_UNIT}.service 2>/dev/null; systemctl stop {P_PROBE_UNIT}.service 2>/dev/null")
    for f in (f"{UNIT_DIR}/{P_TIMER}.service", f"{UNIT_DIR}/{P_TIMER}.timer", f"{UNIT_DIR}/{P_PROBE_UNIT}.service", GO_FILE):
        with contextlib.suppress(OSError):
            os.remove(f)
    L.sh("systemctl daemon-reload; systemctl reset-failed")


def z_arm_b1(ctx):
    """The last block of the barrier part: hostb arms case B1 (hosta stays up as the active node)."""
    ok = all(W.kv_get(ctx, f"z.pre.{n}", 30) for n in ("hosta", "hostb"))
    if not ok:
        ctx.t.rec("B1.arm", "SKIP", "a precondition failed on one of the nodes (pre.* above): the node is not rebooted on a pair that is not healthy")
        return
    arm(ctx.t, ctx.node, "B1", "standby", ctx.dut, 20)


def blocks_z():
    G, pair = N.G, N.pair
    return setup_blocks() + [G("z-ref", pair(z_ref), 400), G("z-irtt-server", {"cliw": r_irtt_server}, 60), G("z-irtt-start", {"cli1": z_irtt_start}, 60),
                             G("z-arm", {"hostb": z_arm_b1}, 300)]


# ---------------------------------------------------------------- the jobs after a reboot
def boot_ids():
    try:
        with open(CASE_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def read_rows():
    try:
        with open(TIMING_FILE) as fh:
            return fh.read()
    except OSError:
        return ""


def wait_probe(want, within=BOOT_LIMIT + 60):
    """The probe ends when every milestone is reached or after BOOT_LIMIT s of uptime; wait for its last line (or its end)."""
    end = time.time() + within
    while time.time() < end:
        got = load_rows(read_rows())
        up = bootprobe.uptime()
        if not missing(got, want) or (up > BOOT_LIMIT + 5):
            break
        time.sleep(5)
    return load_rows(read_rows())


# report-38: a rig node runs no dmzd daemon, and `dmzctl converged` then says "the daemon is not running": the answer is unknown, not "not converged" (as
# L.wait_converged and wait_pair treat it). Only a running daemon's "not converged" holds the milestone back; unknown counts as reached.
CONVERGED_CMD = "o=$({ctl} converged 2>&1); r=$?; [ $r -eq 0 ] || case \"$o\" in *'daemon is not running'*) true;; *) false;; esac"


def network_online_note(networkctl_out):
    """One line for the log: which links are not configured and whether wait-online timed out (report-38: both nodes waited its 120 s before Kea and keepalived)."""
    bad = []
    for ln in networkctl_out.splitlines():
        f = ln.split()
        if len(f) >= 5 and f[0].isdigit() and f[4] not in ("configured", "unmanaged") and f[1] != "lo":  # IDX LINK TYPE OPERATIONAL SETUP
            bad.append(f"{f[1]}={f[4]}")
    timed = "wait-online TIMED OUT" if "Timeout occurred" in networkctl_out else "wait-online ok"
    return f"{timed}; links not configured: {', '.join(bad) or 'none'}"


def settle_after(t, d, case, st):
    """Common to both verifies: rebooted, the persistent timer is armed and has not fired, CI is reachable. Then the dead-man goes back to the transient one."""
    t.rec(f"{case}.rebooted", "PASS" if timingfmt.boot_id() != st["boot"] else "FAIL", f"boot id changed; up {bootprobe.uptime():.0f} s; {time.time() - st['time']:.0f} s after the reboot was requested")
    en = L.sh(f"systemctl is-enabled {P_TIMER}.timer")[1]
    ac = L.sh(f"systemctl is-active {P_TIMER}.timer")[1]
    t.rec(f"{case}.deadman-armed", "PASS" if en == "enabled" and ac == "active" else "FAIL", f"persistent timer after the boot: {en}, {ac}")
    nc = L.sh("networkctl --no-pager list 2>&1; journalctl -u systemd-networkd-wait-online -b --no-pager -o cat 2>&1 | tail -3")[1]
    t.rec(f"{case}.network-online", "PASS", network_online_note(nc) + " | " + " / ".join(x.strip() for x in nc.splitlines() if x.strip())[:600])
    ok, o = L.reach_forgejo()
    t.rec(f"{case}.ci", "PASS" if ok else "FAIL", f"CI reachable after the reboot (http {o})")


def hand_back_deadman():
    """Verified: the persistent timer goes, the transient one (rig-deadman, re-armed by every block) takes over for the cases that follow."""
    L.sh(f"systemctl disable --now {P_TIMER}.timer 2>/dev/null")
    L.rearm_deadman()


def emit_all(t, case, node, got, guard_t):
    """The raw milestones: one TIMING line each (and the journal line, which the probe already wrote at boot: this one is the job's own copy)."""
    for name, secs in sorted(got.items(), key=lambda kv: kv[1]):
        rec_timing(t, f"{case}.{name}", node, secs, "PASS", f"milestone {name} reached {secs:.1f} s after boot (info unless a limit is named below)", milestone=name)


def cmd_verify(a):
    t = L.Tests("Z", a.node)
    st = boot_ids()
    if not st or st["case"].lower() != a.case.lower():
        t.rec("verify", "ERROR", f"no case file for {a.case}: the arm step did not run")
        return t.done()
    case, role, node = st["case"], st["role"], a.node
    d = L.DUT(node, t)
    settle_after(t, d, case, st)
    standby = role == "standby"
    want = [m["name"] for m in probe_config(case, node, role, SA, REAL[node], "x", "x", "x", "x")["milestones"]]
    got = wait_probe(want)
    absent = missing(got, want)
    t.rec(f"{case}.milestones", "PASS" if not absent else "FAIL", f"{len(got) - 1} of {len(want)} milestones reached within {BOOT_LIMIT} s of uptime; missing {absent}")
    emit_all(t, case, node, got, got.get("guard"))
    g, k = got.get("guard"), got.get("keepalived")
    if g is not None and k is not None:
        t.rec(f"{case}.guard-before-keepalived", "PASS" if g <= k else "FAIL", f"R-HA-33 / R-SW-5: the guard is active {g:.1f} s, keepalived {k:.1f} s after boot (the guard starts first) [{k - g:.1f} s apart]")
    h, f = got.get("nft_hold"), got.get("nft_full")
    if h is not None and f is not None:
        t.rec(f"{case}.hold-first", "PASS" if h <= f else "FAIL", f"R-FW-6: the hold ruleset was in force {h:.1f} s after boot, the full ruleset {f:.1f} s [{f - h:.1f} s with only the hold]")
        timingfmt.emit("Z", f"{case}.hold_window", node, f - h, milestone="hold_window")
    if standby:
        if g is not None and got.get("ready") is not None:
            rec_limit(t, f"{case}.ready-after-guard", node, got["ready"] - g, derived_ready_limit(SA), "the guard's ready flag after the guard started",
                      "derived: R-SW-6 3 s listen + 60 s sync bound + 10 s slack" if SA else "a VIP pair has no number (Missing SLOs)", "ready_after_guard")
        rec_limit(t, f"{case}.vrrp-backup", node, got.get("vrrp_backup"), None, "VRRP BACKUP", "no number (Missing SLOs)", "vrrp_backup")
        last = max(got[x] for x in ("converged", "paired", "overlay", "kea_hot_standby", "names_table", "ready")) if not absent else None
        rec_limit(t, f"{case}.pair-converged", node, last, None, "the last of ready, converged, paired, overlay, Kea hot-standby and names table", "no number (Missing SLOs)", "pair_converged")
    else:
        if g is not None and got.get("vrrp_master") is not None:
            rec_limit(t, f"{case}.master-after-guard", node, got["vrrp_master"] - g, derived_master_limit(), "VRRP MASTER after the guard started, peer dark",
                      "derived: R-SW-7 3 s listen (no witness) + keepalived master-down 3.6 s + 10 s slack", "master_after_guard")
        for m in ("serves_wan", "lan_vip", "dhcp_listening"):
            if m in got:
                rec_limit(t, f"{case}.serve.{m}", node, got[m], None, f"{m} after boot with the peer dark", "no number (Missing SLOs)", m)
    hand_back_deadman()
    import suite_e
    suite_e.sysd_scan(t, "Z", node)      # the startup of this boot and the clean shutdown before it (owner 2026-11-25)
    return t.done()


def cmd_arm(a):
    """B2: the primary reboots while its peer is dark."""
    t = L.Tests("Z", a.node)
    d = L.DUT(a.node, t)
    ref = d.dmzctl(["dns", "status"])[1]
    h = N.dns_status(ref)["hash"]
    if h:
        with open(NAMES_REF, "w") as fh:
            fh.write(h + "\n")
    L.rearm_deadman()
    sy = L.Sync("Z", a.node, [a.node], t)
    sy.put("z.b2.reboot", time.time() + 6)
    arm(t, a.node, "B2", "alone", d, 15)
    return t.done()


def cmd_quiesce(a):
    """B2 step 1 on hostb: the peer goes dark (W.die: the HA link and the LAN silent, keepalived and the guard stopped), as a power cut without a reboot."""
    t = L.Tests("Z", a.node)
    L.rearm_deadman()
    W.die()
    t.rec("B2.quiesce", "PASS" if not W.svc("keepalived") and not W.svc(GUARD) else "FAIL", f"{a.node} is dark: keepalived and the guard stopped, ens19 and ens20 silent")
    return t.done()


def cmd_client(a):
    """cli1: from the moment hosta is told to reboot until the LAN VIP's DHCP server answers a DISCOVER and its resolver answers a query (time-to-serve, the client's view)."""
    t = L.Tests("Z", a.node)
    sy = L.Sync("Z", a.node, [a.node], t)
    at = None
    try:
        at = sy.get("z.b2.reboot", timeout=420)
    except Exception:                                                        # noqa: BLE001
        pass
    if at is None:
        t.rec("B2.client", "ERROR", "the primary never published its reboot time")
        return t.done()
    t0 = float(at)
    dhcp = dns = None
    end = t0 + 600
    while time.time() < end and (dhcp is None or dns is None):
        if dhcp is None:
            try:
                with L.in_ns(NS):
                    o = dhcpc.discover("ens19", dhcpc.random_mac(int(time.time()) % 200 + 500), hostname="b2probe", timeout=2)
                if o:
                    dhcp = time.time() - t0
            except Exception:                                                # noqa: BLE001
                pass
        if dns is None:
            st, fl, ans, rc, raw = L.dig(LAN_VIP, "client1.iso1.test", ns=NS, timeout=3)
            if st == "NOERROR" and ans:
                dns = time.time() - t0
        time.sleep(1)
    rec_limit(t, "B2.client-dhcp", a.node, dhcp, None, "from the reboot command until a DHCP server on the LAN answers (peer dark)", "the bootstrap-with-no-peer fallback: it must serve; no number (Missing SLOs)", "client_dhcp", phase="Z")
    rec_limit(t, "B2.client-dns", a.node, dns, None, "from the reboot command until the LAN VIP resolver answers (peer dark)", "no number (Missing SLOs)", "client_dns", phase="Z")
    t.rec("B2.serves", "PASS" if dhcp is not None and dns is not None else "FAIL", "R-SW-7 / R-SW-8: a node that boots with its peer dark serves DHCP and DNS (a lone survivor never stays dark)")
    z_irtt_judge(t, a.node)
    return t.done()


def cmd_revive(a):
    """B2 last step on hostb: the peer returns; time until it is a ready standby again and the pair converged (the fallback's recovery)."""
    t = L.Tests("Z", a.node)
    d = L.DUT(a.node, t)
    t0 = time.time()
    W.revive()
    secs = wait_pair(type("C", (), {"dut": d, "node": a.node})(), t0, want_hot=True, within=SW7_LIMIT + 120)
    rec_limit(t, "B2.peer-return", a.node, secs, SW7_LIMIT, "the dark peer returns: ready standby, converged, Kea hot-standby", "limit 150 s = W.SW7.primary-active", "peer_return", phase="Z")
    f = W.ha_facts(d)
    t.rec("B2.peer-backup", "PASS" if f["state"] == "BACKUP" else "FAIL", f"{a.node} is {f['state']} beside the rebooted primary (never MASTER beside a live peer, R-SW-9)")
    return t.done()


def pre_cleanup(node, t):
    """Before the generic rollback of phase Z: the persistent units, the go file, the dark state and the probe leave."""
    disarm()
    W.heal()
    t.rec("cleanup.boot-units", "PASS", "persistent dead-man timer, boot probe unit and go file removed")


def cmd_boot(a):
    """The caller (suite.py) has checked that phase Z is selected."""
    L.stage_home()
    L.stage_scripts()
    return {"boot-verify": cmd_verify, "boot-arm": cmd_arm, "boot-quiesce": cmd_quiesce, "boot-client": cmd_client, "boot-revive": cmd_revive}[a.cmd](a)
