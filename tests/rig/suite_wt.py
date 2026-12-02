#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase WT: the lease witness `dmzd-witness` on the shared-ha rig (rig-sa-suite.yml `phases: WT`; R-SW-29, Q-LEASE-6, Q-LEASE-7; plan: docs/dev/WITNESS-PLAN.md).
WRITTEN, FIRST RUN PENDING; only WT1 is a real block so far. The behaviour blocks WT2..WT7 are TODO skips until the owner answers Q-LEASE-8 and the questions that change what
the guard does with the lease (WITNESS-PLAN.md section 6): the guard does not use the witness yet (slice c2). Ids are `WT<n>.<name>`.
The id is two letters because every single letter A..Z is a phase already (D is the rollback guard A8, E the C3 reboot, ...).

Fixture (as phases I and K): the shared-ha pair behind the fake ISP (phase W's sw0/fixture/sw1 blocks, manual takeback), rigcfg.i_pair; sa-cli (logical cli1) runs the witness in
its LAN namespace on its reserved address, UDP 7947, with the pair's sync key. The witness is on the LAN because R-SW-29 wants a place both nodes reach without the WAN (sa-isp is the WAN side).
The packaged unit runs in the root namespace of a normal host; the rig puts the client's NIC in a namespace, so the rig starts the same binary with the same flags as a transient unit.

    WT1  the witness runs and both nodes reach it (R-SW-29): the binary is there (the build fetched it), it serves pair 17 on the LAN address, `dmzd-witness status` reads its state file,
         a signed probe from each node (`dmzd-witness probe`, the pair's key, no state change) is answered `info` with the holder and the epoch, a probe with another key gets no answer,
         and the packaged unit file passes `systemd-analyze verify`
    WT2  both nodes obtain the lease and exactly one holds it (R-SW-23, R-SW-29)                              TODO: needs slice c2 (the guard asks) and Q-LEASE-8
    WT3  the epoch advances on failover (R-SW-29)                                                              TODO: slice c2
    WT4  LAN split with both nodes reaching the witness: exactly one keeps the WAN (R-SW-29, R-SW-28)          TODO: slice c2 and the owner's answer on the double-active hole
    WT5  witness down: no failover, the holder keeps its role, the alert fires, recovery (Q-LEASE-6)           TODO: slice c2, AL-WIT-2 severity
    WT6  a stale epoch is fenced (R-SW-23)                                                                     TODO: slice c2 and the state-file write-failure rule
    WT7  doctor, status and metrics lines (R-SW-31)                                                            TODO: slice c2

Block ids: sw0 fixture apply sw1 clients settle wt1-start wt1-running wt1-reach wt1-unit wt2-lease wt3-epoch wt4-split wt5-down wt6-stale wt7-status final.
`only WT: wt1-start wt1-running wt1-reach` (tests/rig/SUITE) restricts a run, after the setup blocks. Local rehearsal without a rig: tests/test_rig_suite.py (PhaseWT).
"""
import json
import os
import re
import sys

import rigcfg
import suite_i as I
import suite_n as N
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
SA = True                                              # phase WT runs on the sa rig only (the witness is for a shared-WAN pair)
PAIR = "17"                                            # the vrid rigcfg.i_pair gives the pair
WIT_PORT = 7947
WIT_ADDR = N.RES                                       # cli1's reserved LAN address: the nodes reach it through the LAN, never the WAN
D_DIR = f"{L.STATE}/wt"
WIT_UNIT = "rig-wt-witness"
WIT_STATE = f"{D_DIR}/state.json"
WIT_KEY = f"{D_DIR}/sync.key"
HERE = os.path.dirname(os.path.abspath(__file__))
UNIT_FILE = os.path.join(HERE, "..", "..", "packaging", "arch", "dmzd-witness.service")


def witness_bin():
    """The dmzd-witness binary the build put on this node (dmzd_build.py fetch), or None."""
    p = os.path.join(L.dmzd_bin_dir(), "dmzd-witness")
    return p if os.access(p, os.X_OK) else None


def judge_probe(text):
    """-> (ok, detail) for the output of `dmzd-witness probe`: JSON with kind info and the holder and epoch fields."""
    try:
        d = json.loads(text)
    except ValueError:
        return False, f"not JSON: {text.strip()[:120]!r}"
    if d.get("kind") != "info":
        return False, f"kind {d.get('kind')!r}, want info (a probe never grants)"
    if not isinstance(d.get("epoch"), int) or "holder" not in d:
        return False, f"no holder or epoch in {sorted(d)}"
    return True, f"info, holder {d['holder']!r}, epoch {d['epoch']}, lease {d.get('lease_ms')} ms"


def judge_status(text, pair=PAIR):
    """-> (ok, detail) for `dmzd-witness status`: the JSON names the pair once a holder was granted, or is the empty state."""
    try:
        d = json.loads(text)
    except ValueError:
        return False, f"not JSON: {text.strip()[:120]!r}"
    if d.get("pair") not in ("", pair):
        return False, f"the state file is of pair {d.get('pair')!r}, not {pair!r}"
    return True, f"pair {d.get('pair')!r}, holder {d.get('holder')!r}, epoch {d.get('epoch')}"


def judge_serving(journal, pair=PAIR):
    """-> (ok, detail): the witness logged `serving pair <pair> on <addr>`."""
    m = re.search(rf"serving pair {re.escape(pair)} on (\S+)", journal)
    return (True, f"serving on {m.group(1)}") if m else (False, "no 'serving pair' line in the journal")


# ------------------------------------------------------------------ WT1
def wt1_start(ctx):
    """cli1: the key, the state directory and the witness as a transient unit in the LAN namespace."""
    t = ctx.t
    b = witness_bin()
    if not b:
        t.skip("WT1.bin", f"no dmzd-witness in {L.dmzd_bin_dir()}: the build did not include it")
        return
    I.write_file(WIT_KEY, rigcfg.SYNC_KEY + "\n", 0o600)
    os.makedirs(D_DIR, mode=0o700, exist_ok=True)
    if os.path.exists(WIT_STATE):
        os.unlink(WIT_STATE)                                # a clean epoch 0 each run (safe to run twice)
    ok, out = L.systemd_run(WIT_UNIT, f"{b} serve --pair {PAIR} --listen {WIT_ADDR}:{WIT_PORT} --key-file {WIT_KEY} --state {WIT_STATE} --name sa-cli", ns=NS)
    t.rec("WT1.start", "PASS" if ok else "FAIL", f"dmzd-witness serve as {WIT_UNIT} in netns {NS} on {WIT_ADDR}:{WIT_PORT} (R-SW-29): {out.strip()[:100]}")


def wt1_running(ctx):
    t = ctx.t
    if not witness_bin():
        t.skip("WT1.running", "no dmzd-witness binary on this node")
        return
    t.rec("WT1.running.unit", "PASS" if W.svc(WIT_UNIT) else "FAIL", f"{WIT_UNIT} is active")
    t.run("WT1.running.journal", lambda: judge_serving(L.sh(f"journalctl -u {WIT_UNIT} --no-pager -n 50")[1]))
    rc, out = L.sh([witness_bin(), "status", "--state", WIT_STATE])
    ok, detail = judge_status(out) if rc == 0 else (False, f"exit {rc}: {out.strip()[:100]}")
    t.rec("WT1.running.status", "PASS" if ok else "FAIL", detail)
    rc, out = L.sh(f"ss -H -uln 'sport = :{WIT_PORT}'", ns=NS)
    t.rec("WT1.running.socket", "PASS" if WIT_ADDR in out else "FAIL", f"a UDP socket on {WIT_ADDR}:{WIT_PORT} in the LAN namespace: {out.strip()[:100]}")


def wt1_reach(ctx):
    """Each node: a signed probe over the LAN is answered; the same probe with another key is not (R-SW-29)."""
    t = ctx.t
    b = witness_bin()
    if not b:
        t.skip("WT1.reach", "no dmzd-witness binary on this node: no probe client")
        return
    os.makedirs(D_DIR, mode=0o700, exist_ok=True)
    I.write_file(f"{D_DIR}/other.key", "another-key-0123456789abcdef0123456789abcdef\n", 0o600)
    I.write_file(WIT_KEY, rigcfg.SYNC_KEY + "\n", 0o600)
    args = f"probe --addr {WIT_ADDR}:{WIT_PORT} --pair {PAIR} --node {ctx.node}"
    rc, out = L.sh(f"{b} {args} --key-file {WIT_KEY}")
    ok, detail = judge_probe(out) if rc == 0 else (False, f"exit {rc}: {out.strip()[:120]}")
    t.rec("WT1.reach.probe", "PASS" if ok else "FAIL", f"{ctx.node} -> {WIT_ADDR}:{WIT_PORT}: {detail}")
    rc, out = L.sh(f"{b} {args} --key-file {D_DIR}/other.key")
    t.rec("WT1.reach.wrongkey", "PASS" if rc == 1 else "FAIL", f"{ctx.node}: a probe signed with another key gets no answer (exit {rc})")
    rc, out = L.sh(f"{b} {args} --key-file {WIT_KEY}")
    ok2 = rc == 0 and judge_probe(out)[0] and json.loads(out).get("epoch") == 0
    t.rec("WT1.reach.nostate", "PASS" if ok2 else "FAIL", f"{ctx.node}: probes never move the lease (epoch still 0)")


def wt1_unit(ctx):
    """cli1: the packaged unit file is well formed for systemd (the rig cannot run it in the LAN namespace)."""
    t = ctx.t
    if not os.path.exists(UNIT_FILE):
        t.skip("WT1.unit", f"{UNIT_FILE} is not in the checkout on this node")
        return
    rc, out = L.sh("command -v systemd-analyze")
    if rc:
        t.skip("WT1.unit", "no systemd-analyze on this node")
        return
    rc, out = L.sh(f"systemd-analyze verify {UNIT_FILE}")
    bad = [ln for ln in out.splitlines() if "dmzd-witness.service" in ln and ("Unknown" in ln or "Failed" in ln or "bad" in ln.lower())]
    t.rec("WT1.unit", "PASS" if not bad else "FAIL", f"systemd-analyze verify dmzd-witness.service: {'; '.join(bad)[:200] or 'no complaint about the unit'}")


# ------------------------------------------------------------------ WT2..WT7: TODO until the owner answers (WITNESS-PLAN.md section 6)
def todo(tid, why):
    def fn(ctx):
        ctx.t.skip(tid, f"TODO: {why} (docs/dev/WITNESS-PLAN.md section 6)")
    return fn


TODOS = [("wt2-lease", "WT2", "both nodes obtain the lease, exactly one holds it (R-SW-23, R-SW-29): needs slice c2 and the answer to Q-LEASE-8"),
         ("wt3-epoch", "WT3", "the epoch advances on failover (R-SW-29): needs slice c2"),
         ("wt4-split", "WT4", "LAN split, exactly one node keeps the WAN, checked on the wire and by address (R-SW-29, R-SW-28): needs slice c2 and the owner's answer on the double-active hole"),
         ("wt5-down", "WT5", "witness down: no failover, the holder keeps its role, AL-WIT-1 and AL-WIT-2 fire, recovery (Q-LEASE-6): needs slice c2 and the AL-WIT-2 severity"),
         ("wt6-stale", "WT6", "a stale epoch is fenced (R-SW-23): needs slice c2 and the state-file write-failure rule"),
         ("wt7-status", "WT7", "doctor, status and metrics lines (R-SW-31): needs slice c2")]


def wt_final(ctx):
    if ctx.node == "cli1":
        L.stop_unit(WIT_UNIT)
    L.sh(f"rm -rf {D_DIR}")
    ctx.t.rec("final.services", "PASS", f"{ctx.node}: the witness unit and the phase's files are gone; the cleanup jobs roll the nodes back")


# ------------------------------------------------------------------ the phase
def blocks(sa=None):
    G = N.G
    B_ = [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
          G("fixture", {"cliw": W.w_fixture}, 300),
          G("apply", {"hosta": I.i_apply, "hostb": I.i_apply, "cliw": W.w_prep}, 1500),
          G("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, 600),
          G("clients", {"cli1": N.n_clients}, 420),
          G("settle", {"hosta": N.settle("WT.pre"), "hostb": N.settle("WT.pre")}, 420),
          G("wt1-start", {"cli1": wt1_start}, 120),
          G("wt1-running", {"cli1": wt1_running}, 60),
          G("wt1-reach", {"hosta": wt1_reach, "hostb": wt1_reach}, 120),
          G("wt1-unit", {"cli1": wt1_unit}, 60)]
    for name, tid, why in TODOS:
        B_.append(G(name, {"hosta": todo(tid, why)}, 30))
    B_.append(G("final", {"hosta": wt_final, "hostb": wt_final, "cli1": wt_final}, 120))
    return B_


def cleanup(node, t):
    """cli1 stops the witness unit and gives the NIC back; the DUTs roll back; cliw changed nothing beyond phase W's fixture."""
    if node in ("hosta", "hostb"):
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
        L.sh(f"rm -rf {D_DIR}")
    elif node == "cli1":
        L.stop_unit(WIT_UNIT)
        L.sh(f"rm -rf {D_DIR}")
        c = L.Client(node, t)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        L.sh(f"{sys.executable} {HERE}/ispfix.py teardown; ip link del swm0 2>/dev/null; ip netns del ispt 2>/dev/null")
        t.skip("cleanup", "cliw keeps the coordinator until the last phase")
    return t.done()
