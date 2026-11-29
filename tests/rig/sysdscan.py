#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Startup and shutdown of a node, read from systemd's own journal records. Stdlib only; the parsers are pure (tests/test_rig_sysdscan.py).

Owner, 2026-11-25: "We should make a test cycle related to examining systemd startup and shutdown, we can emit details into loki for analysis." The goal:
"start and stop as rapidly as possible without corrupting or preventing other devices from reacting to us, and without timeing out during critical
operations."

What it reads: the manager's structured records (MESSAGE_ID of sd-messages.h: unit starting, started, stopping, stopped, failed; startup finished) of the
CURRENT boot (startup) and of the boot BEFORE it (its shutdown), keepalived's and the kernel's lines, and the corruption markers of the current boot.

What it checks (a FAIL each):
    start.failed     a unit of the dmzd stack failed during startup
    start.timeout    any unit's start, start-pre or job timed out (a critical operation timed out)
    online           network-online.target was reached more than ONLINE_LIMIT s after systemd-networkd began to start (derived: R-SW-45's 10 s cap plus 5 s
                     slack). Owner, 2026-11-28: "we should consider from networkd start ,but we shuold separately track the rest of the pre-networkd sleep
                     problems." Run 967: both rig-sa nodes were online within a second of networkd's start, after 11 to 20 s of mounts and journal flush.
                     A boot without a networkd start record falls back to "after userspace began".
    stop.timeout     a unit of the dmzd stack was killed or timed out while stopping (the previous boot's shutdown)
    stop.failed      a unit of the dmzd stack failed while stopping
    stop.order       keepalived, bird or conntrackd was still running when systemd-networkd began to stop: its last words (VRRP priority 0, the BGP
                     notification, the conntrack sync) could not leave, so the peers wait out their timers instead of reacting at once
    vrrp.priority0   the node was VRRP MASTER at shutdown and keepalived did not send priority 0 (the peer would wait for the master-down timer)
    corrupt          the current boot shows a sign of an unclean shutdown (journald files, filesystem recovery, Kea's lease file)
    dmzd_agrees      dmzd's own boot check (R-ALERT-9, `dmzctl doctor --json` boot lines) agrees with this scan: AL-BOOT-1 exactly when `online` fails,
                     AL-BOOT-4 whenever `start.failed` fails (Q-ALERT-2); not judged without a boot section
Everything else is a number, recorded as information: the totals, network-online, the time before networkd (pre_networkd) with the slowest units that
finished before it, the shutdown length, and every unit's start and stop time.

Where it goes: one `rig-sysd` journal line per unit and kind (`kind=start|stop`), one per finding (`kind=finding`) and one summary (`kind=summary`), key=value
like rig-timing (tests/rig/timingfmt.py), so the node's Loki shipping keeps them (tools/sysd_report.py aggregates them across boots); the totals also go out
as rig-timing lines (tools/timing_report.py --loki).

    python3 tests/rig/sysdscan.py [--phase Z] [--emit] [--json]      on a node, as root: scan this boot and the one before, print the findings
"""
import argparse
import json
import os
import re
import subprocess
import sys

import timingfmt

TAG = "rig-sysd"
STARTING = "7d4958e842da4a758f6c1cdc7b36dcc5"
STARTED = "39f53479d3a045ac8e11786248231fbf"
STOPPING = "de5b426a63be47a7b6ac3eaac82e2f6f"
STOPPED = "9d1aaa27d60140bd96365438aad20286"
FAILED = "be02cf6855d2428ba40df7e9d022f03d"
FINISHED = "b07a249cd024414a82dd00cd181378ff"

BOOT_TAIL = 60.0         # s after "Startup finished" that still count as the startup (the dmzd stack settles: guard, keepalived, Kea)
ONLINE_LIMIT = 15.0      # derived: R-SW-45 caps wait-online at 10 s, plus 5 s slack; R-NET-13 (Q-NET-7) keeps every topology inside it
NETWORKD = "systemd-networkd.service"
STACK = re.compile(r"^(dmz|dmzd|keepalived|conntrackd|kea-|dnsdist|kresd|knot-resolver|chronyd|bird|nftables|systemd-networkd)")
TIMEOUT_START = re.compile(r"(start|start-pre|start-post) operation timed out|Job .* timed out")
TIMEOUT_STOP = re.compile(r"State '(stop-sigterm|stop-final-sigterm|stop-sigkill|final-sigterm|final-sigkill|stop-post)' timed out|"
                          r"Killing process \d+ .*with signal SIGKILL|(stop|stop-post) operation timed out")
FAT_DIRTY = re.compile(r"FAT-fs \(([^)]+)\).*not properly unmounted")  # Q-ALERT-3: follows every clean reboot on the boot partition; recorded, not judged
CORRUPT = re.compile(r"corrupted or uncleanly shut down|EXT4-fs error|EXT4-fs .*recovery complete|XFS .*Starting recovery|BTRFS .*(error|corrupt)|"
                     r"DHCPSRV_MEMFILE_LEASE_FILE_LOAD_FAILED|DHCPSRV_MEMFILE_LFC_.*FAIL")
# (unit that must have stopped, unit whose stop must not have begun yet): their last packets need the network
STOP_ORDER = (("keepalived.service", "systemd-networkd.service"), ("bird.service", "systemd-networkd.service"),
              ("conntrackd.service", "systemd-networkd.service"))
VRRP_STATE = re.compile(r"Entering (MASTER|BACKUP|FAULT) STATE")
PRIORITY0 = re.compile(r"sent 0 priority")
FINISHED_PART = re.compile(r"((?:[\d.]+(?:min|ms|us|s|h)\s*)+)\((firmware|loader|kernel|initrd|userspace)\)")


def secs(text):
    """systemd's duration text ("1min 2.345s", "21.183s", "850ms") -> seconds."""
    total = 0.0
    for num, unit in re.findall(r"([\d.]+)\s*(min|ms|us|s|h)", text or ""):
        total += float(num) * {"h": 3600, "min": 60, "s": 1, "ms": 1e-3, "us": 1e-6}[unit]
    return total


def entries(text):
    """`journalctl -o json` text -> [dict] (one JSON object per line; a line that does not parse is skipped)."""
    out = []
    for ln in (text or "").splitlines():
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def mono(e):
    try:
        return int(e.get("__MONOTONIC_TIMESTAMP", 0)) / 1e6
    except (TypeError, ValueError):
        return 0.0


def spans(es, begin, end):
    """{unit: (t_begin, t_end, result)} from the first `begin` record of a unit to the next `end` or failed record of it. result: done, failed, open."""
    out = {}
    for e in es:
        u, mid = e.get("UNIT"), e.get("MESSAGE_ID")
        if not u:
            continue
        if mid == begin and u not in out:
            out[u] = [mono(e), None, "open"]
        elif mid in (end, FAILED) and u in out and out[u][2] == "open":
            out[u][1], out[u][2] = mono(e), "failed" if mid == FAILED else "done"
        elif mid == end and u not in out:          # a target or a unit without a begin record (a target is "reached", never "starting")
            out[u] = [mono(e), mono(e), "done"]
    return {u: tuple(v) for u, v in out.items()}


def startup(es, kernel_s=None):
    """The current boot's startup: {"units": spans, "kernel": s, "userspace": s, "total": s, "online": s since userspace began, "failed": [unit],
    "timeouts": [message]}."""
    r = {"units": spans(es, STARTING, STARTED), "failed": [], "timeouts": [], "kernel": kernel_s, "userspace": None, "total": None, "online": None,
         "online_net": None, "pre_networkd": None, "pre_slow": []}
    for e in es:
        msg = e.get("MESSAGE") or ""
        if e.get("MESSAGE_ID") == FINISHED:
            parts = {k: secs(v) for v, k in FINISHED_PART.findall(msg)}
            if "kernel" in parts:
                r["kernel"] = parts["kernel"] + parts.get("initrd", 0.0)      # userspace begins after the kernel and the initrd
            r["userspace"] = parts.get("userspace")
            tot = re.search(r"=\s*((?:[\d.]+(?:min|ms|us|s|h)\s*)+)", msg)
            r["total"] = secs(tot.group(1)) if tot else None
        if e.get("MESSAGE_ID") == FAILED and e.get("UNIT"):
            r["failed"].append(e["UNIT"])
        if TIMEOUT_START.search(msg):
            r["timeouts"].append(f"{e.get('UNIT', '?')}: {msg}")
    if r["total"] is not None:      # the boot only: a unit started hours later (a timer, a restart) is not part of the startup
        r["units"] = {u: v for u, v in r["units"].items() if v[0] <= r["total"] + BOOT_TAIL}
    on = r["units"].get("network-online.target")
    if on and on[1] is not None:
        r["online"] = on[1] - (r["kernel"] or 0.0)
    nd = r["units"].get(NETWORKD)
    if nd:
        r["pre_networkd"] = nd[0] - (r["kernel"] or 0.0)
        if on and on[1] is not None:
            r["online_net"] = on[1] - nd[0]
        r["pre_slow"] = sorted(((b - a, u) for u, (a, b, _) in r["units"].items() if b is not None and b <= nd[0] and b > a), reverse=True)[:5]
    return r


def shutdown(es):
    """The previous boot's shutdown: {"units": spans of stopping -> stopped, "t0": the stop of multi-user.target (else the first stopping record),
    "total": t0 to the last record of the boot, "failed": [unit], "timeouts": [message]}."""
    r = {"units": spans(es, STOPPING, STOPPED), "failed": [], "timeouts": [], "t0": None, "total": None}
    stops = [mono(e) for e in es if e.get("MESSAGE_ID") in (STOPPING, STOPPED)]
    mu = r["units"].get("multi-user.target")
    r["t0"] = mu[0] if mu else (min(stops) if stops else None)
    if r["t0"] is not None and es:
        r["total"] = max(mono(e) for e in es) - r["t0"]
        # only the records of the shutdown count: a unit stopped and started again hours earlier is not part of it
        r["units"] = {u: v for u, v in spans([e for e in es if mono(e) >= r["t0"]], STOPPING, STOPPED).items()}
    for e in es:
        if r["t0"] is not None and mono(e) < r["t0"]:
            continue
        msg = e.get("MESSAGE") or ""
        if e.get("MESSAGE_ID") == FAILED and e.get("UNIT"):
            r["failed"].append(e["UNIT"])
        if TIMEOUT_STOP.search(msg):
            r["timeouts"].append(f"{e.get('UNIT', '?')}: {msg}")
    return r


def order_violations(units):
    """[(a, b)] where unit a was still running when unit b began to stop (STOP_ORDER), both present in the shutdown."""
    out = []
    for a, b in STOP_ORDER:
        if a in units and b in units and units[a][1] is not None and units[a][1] > units[b][0]:
            out.append((a, b))
    return out


def master_at_shutdown(keepalived_text):
    """keepalived's lines of the previous boot -> (was the last VRRP state MASTER, was priority 0 sent after it)."""
    last, sent = None, False
    for ln in (keepalived_text or "").splitlines():
        m = VRRP_STATE.search(ln)
        if m:
            last, sent = m.group(1), False
        elif PRIORITY0.search(ln):
            sent = True
    return last == "MASTER", sent


STOP_SEEN = re.compile(r"Stopping|Stopped|Deactivated|removing VIPs|VRRP state: STOP")


def stop_logged(keepalived_text):
    """Did the previous boot's journal keep keepalived's stop at all, after its last VRRP state? The last lines before a reboot do not always reach the disk
    (rig run 948: Loki has `sent 0 priority` from the live journal, `journalctl -b -1` on the rebooted node has no stop line at all). Without one, the
    priority 0 check cannot judge."""
    seen = False
    for ln in (keepalived_text or "").splitlines():
        if VRRP_STATE.search(ln):
            seen = False
        elif STOP_SEEN.search(ln) or PRIORITY0.search(ln):
            seen = True
    return seen


def stack(units):
    return {u: v for u, v in units.items() if STACK.match(u)}


def findings(up, down, ka_text, corrupt_lines):
    """[(id, ok, text)] of the checks in the module text. `down` is None when there is no previous boot in the journal."""
    out = []
    bad = sorted(u for u in set(up["failed"]) if STACK.match(u))
    out.append(("start.failed", not bad, f"units of the dmzd stack that failed during startup: {bad or 'none'}"))
    out.append(("start.timeout", not up["timeouts"], f"start timeouts: {up['timeouts'][:5] or 'none'}"))
    if up.get("online_net") is not None:
        out.append(("online", up["online_net"] <= ONLINE_LIMIT,
                    f"network-online.target {up['online_net']:.1f} s after systemd-networkd began to start (limit {ONLINE_LIMIT:.0f} s, derived: R-SW-45 10 s "
                    f"cap + 5 s slack); not judged: {up['online']:.1f} s after userspace began, {up['pre_networkd']:.1f} s of it before networkd"))
    elif up["online"] is not None:
        out.append(("online", up["online"] <= ONLINE_LIMIT, f"network-online.target {up['online']:.1f} s after userspace began (no networkd start record; limit {ONLINE_LIMIT:.0f} s, derived: R-SW-45 10 s cap + 5 s slack)"))
    out.append(("corrupt", not corrupt_lines, f"signs of an unclean shutdown in this boot: {corrupt_lines[:3] or 'none'}"))
    if down is None:
        return out
    st = [m for m in down["timeouts"] if STACK.match(m.split(":")[0])]
    other = [m for m in down["timeouts"] if not STACK.match(m.split(":")[0])]
    out.append(("stop.timeout", not st, f"dmzd stack killed or timed out while stopping: {st[:5] or 'none'}; other units: {other[:3] or 'none'}"))
    bad = sorted(u for u in set(down["failed"]) if STACK.match(u))
    out.append(("stop.failed", not bad, f"units of the dmzd stack that failed while stopping: {bad or 'none'}"))
    v = order_violations(down["units"])
    out.append(("stop.order", not v, f"still running when the network began to stop: {[a for a, _ in v] or 'none'}"))
    was_master, sent = master_at_shutdown(ka_text)
    if was_master and not sent and not stop_logged(ka_text):
        out.append(("vrrp.priority0", True, "MASTER at shutdown; not judged: the previous boot's journal ends before keepalived's stop (its last lines did not "
                                            "reach the disk), so it cannot say whether priority 0 was sent; the peer's takeover time is the evidence"))
    elif was_master:
        out.append(("vrrp.priority0", sent, "MASTER at shutdown; keepalived " + ("sent priority 0: the peer took over at once" if sent else
                                                                                    "did NOT send priority 0: the peer waited for the master-down timer")))
    return out


# Q-ALERT-2: dmzd's own boot check (R-ALERT-9, `dmzctl doctor`'s boot lines) must agree with this scan where both judge the same thing.
AGREE = (("online", "AL-BOOT-1", True),         # both ways: the scan fails exactly when dmzd raises AL-BOOT-1
         ("start.failed", "AL-BOOT-4", False))  # one way: a stack unit the scan saw fail is AL-BOOT-4 (dmzd also raises it for a stack unit's start timeout)


def dmzd_verdict(doctor_json):
    """`dmzctl doctor --json` text -> the set of AL-BOOT ids it raised, or None when it has no boot section to judge (an older dmzd, the boot still
    starting, output that does not parse)."""
    try:
        d = json.loads(doctor_json or "")
    except ValueError:
        return None
    boot = [f for f in d.get("findings") or [] if f.get("check") == "boot"]
    if not boot or (len(boot) == 1 and "still starting" in (boot[0].get("text") or "")):
        return None
    return {f["alert"] for f in boot if (f.get("alert") or "").startswith("AL-BOOT-")}


def unjudged_why(doctor_json):
    """Why `dmzctl doctor --json` gave no boot section to judge, in a few words (run 983: hosta was not judged, and nothing said why)."""
    try:
        d = json.loads(doctor_json or "")
    except ValueError:
        return "the doctor's output is not JSON: " + repr((doctor_json or "")[:160])
    fs = d.get("findings") or []
    boot = [f for f in fs if f.get("check") == "boot"]
    if boot:
        return boot[0].get("text") or "boot section without text"
    bad = [f"{f.get('check')}: {f.get('text')}" for f in fs if f.get("level") == "defect"][:2]
    return "no boot section; defects: " + ("; ".join(bad)[:240] if bad else f"none ({len(fs)} findings)")


def agreement(found, ids):
    """(ok, text): do the scan's findings and dmzd's AL-BOOT ids agree (AGREE)? ids None: not judged."""
    if ids is None:
        return True, "not judged: dmzctl doctor has no boot section (an older dmzd, or the boot is still starting)"
    failed = {fid for fid, ok, _ in found if not ok}
    judged = {fid for fid, _, _ in found}
    bad = []
    for fid, aid, both in AGREE:
        if fid not in judged:
            continue
        if fid in failed and aid not in ids:
            bad.append(f"the scan failed {fid} but dmzd did not raise {aid}")
        elif both and fid not in failed and aid in ids:
            bad.append(f"dmzd raised {aid} but the scan passed {fid}")
    return not bad, "; ".join(bad) or f"dmzd's boot check agrees with the scan (dmzd raised {sorted(ids) or 'nothing'})"


def lines(phase, node, up, down, found, run=None, sha=None, boot=None):
    """The rig-sysd key=value lines (fixed key order, like rig-timing)."""
    base = {"phase": phase, "node": node, "run": run or timingfmt.run_number(), "sha": sha or timingfmt.short_sha(), "boot_id": boot or timingfmt.boot_id()}
    out = []

    def line(**kv):
        d = dict(base, **kv)
        out.append(" ".join(f"{k}={timingfmt.clean(v)}" for k, v in d.items()))
    for u, (a, b, res) in sorted(up["units"].items()):
        if b is not None:
            line(kind="start", unit=u, at=f"{a:.2f}", seconds=f"{b - a:.2f}", result=res)
    for u, (a, b, res) in sorted((down or {"units": {}})["units"].items()):
        t0 = down["t0"] or 0.0
        line(kind="stop", unit=u, at=f"{a - t0:.2f}", seconds=f"{(b - a) if b is not None else -1:.2f}", result=res)
    for fid, ok, text in found:
        line(kind="finding", id=fid, result="pass" if ok else "fail", text=text[:300])
    line(kind="summary", kernel=f"{up['kernel'] or -1:.2f}", userspace=f"{up['userspace'] or -1:.2f}", total=f"{up['total'] or -1:.2f}",
         online=f"{up['online'] if up['online'] is not None else -1:.2f}", shutdown=f"{(down or {}).get('total') or -1:.2f}",
         online_net=f"{up['online_net'] if up.get('online_net') is not None else -1:.2f}",
         pre_networkd=f"{up['pre_networkd'] if up.get('pre_networkd') is not None else -1:.2f}")
    return out


# ------------------------------------------------------------------ on the node
def sh(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (subprocess.TimeoutExpired, OSError) as ex:
        return 1, str(ex)


def has_previous_boot():
    rc, out = sh("journalctl --list-boots --no-pager -q")
    return rc == 0 and len([ln for ln in out.splitlines() if ln.strip()]) >= 2


def scan():
    """(startup, shutdown or None, keepalived text, corruption lines) of this node."""
    fields = "--output-fields=MESSAGE,MESSAGE_ID,UNIT,JOB_TYPE,JOB_RESULT"
    up = startup(entries(sh(f"journalctl -b 0 -o json _PID=1 {fields} --no-pager", 120)[1]))
    down, ka = None, ""
    if has_previous_boot():
        down = shutdown(entries(sh(f"journalctl -b -1 -o json _PID=1 {fields} --no-pager", 120)[1]))
        ka = sh("journalctl -b -1 -u keepalived -o cat --no-pager", 60)[1]
    corrupt = [ln for ln in sh("journalctl -b 0 -o cat --no-pager", 120)[1].splitlines() if CORRUPT.search(ln)]
    return up, down, ka, corrupt


def wait_finished(limit=180, sleep=None, state=None):
    """Wait until systemd no longer says the boot is starting (at most `limit` s); returns the last state. dmzd's boot check judges a finished boot only."""
    import time
    sleep = sleep or time.sleep
    state = state or (lambda: sh("systemctl is-system-running", 10)[1].strip())
    st = state()
    waited = 0
    while st in ("starting", "initializing") and waited < limit:
        sleep(5)
        waited += 5
        st = state()
    return st


def emit(text_lines):
    for ln in text_lines:
        subprocess.run(["logger", "-t", TAG, ln], check=False)


def run(t, phase, node, emit_lines=True):
    """Scan, record every finding as a test result `<phase>.sysd.<id>` and the totals as TIMING lines, and send the lines to the journal."""
    up, down, ka, corrupt = scan()
    found = findings(up, down, ka, corrupt)
    for fid, ok, text in found:
        t.rec(f"sysd.{fid}", "PASS" if ok else "FAIL", f"{node}: {text}")
    for tid, val in (("sysd.startup_total", up["total"]), ("sysd.userspace", up["userspace"]), ("sysd.network_online", up["online"]),
                     ("sysd.online_after_networkd", up.get("online_net")), ("sysd.pre_networkd", up.get("pre_networkd")),
                     ("sysd.shutdown_total", (down or {}).get("total"))):
        if val is not None:
            print(timingfmt.console_line(phase, tid, node, val), flush=True)
            if emit_lines:
                timingfmt.emit(phase, tid, node, val, milestone=tid.split(".")[-1])
    slow = sorted(((b - a, u) for u, (a, b, _) in stack(up["units"]).items() if b is not None), reverse=True)[:5]
    print(f"sysd {node}: slowest stack starts {[(u, round(d, 2)) for d, u in slow]}", flush=True)
    print(f"sysd {node}: slowest units before networkd (tracked, not judged) {[(u, round(d, 2)) for d, u in up.get('pre_slow', [])]}", flush=True)
    if down:
        slow = sorted(((b - a, u) for u, (a, b, _) in stack(down["units"]).items() if b is not None), reverse=True)[:5]
        print(f"sysd {node}: slowest stack stops {[(u, round(d, 2)) for d, u in slow]}", flush=True)
    fat = [ln for ln in sh("journalctl -b 0 -k -o cat --no-pager", 60)[1].splitlines() if FAT_DIRTY.search(ln)]
    print(f"sysd {node}: FAT 'not properly unmounted' lines this boot (Q-ALERT-3, information): {fat[:2] or 'none'}", flush=True)
    wait_finished()  # run 981: hostb was still "starting" 61 s after its boot, so the doctor had no boot section to compare
    doc = sh("dmzctl doctor --json --no-probe", 300)[1]
    ids = dmzd_verdict(doc)
    ok, text = agreement(found, ids)
    if ids is None:
        text += " [" + unjudged_why(doc) + "]"
    t.rec("sysd.dmzd_agrees", "PASS" if ok else "FAIL", f"{node}: {text}")
    if emit_lines:
        emit(lines(phase, node, up, down, found))
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--phase", default="I")
    ap.add_argument("--node", default=os.uname().nodename.split(".")[0])
    ap.add_argument("--emit", action="store_true", help="send the rig-sysd lines to the journal (Loki)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    up, down, ka, corrupt = scan()
    found = findings(up, down, ka, corrupt)
    if a.emit:
        emit(lines(a.phase, a.node, up, down, found))
    if a.json:
        print(json.dumps({"startup": {k: v for k, v in up.items() if k != "units"}, "shutdown": {k: v for k, v in (down or {}).items() if k != "units"},
                          "findings": found}, indent=2, default=str))
    else:
        for fid, ok, text in found:
            print(f"{'PASS' if ok else 'FAIL'} {fid}: {text}")
    return 0 if all(ok for _, ok, _ in found) else 1


if __name__ == "__main__":
    sys.exit(main())
