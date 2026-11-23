# SPDX-License-Identifier: GPL-2.0-only
"""Phase S torture extras (docs/ci/TESTING.md tier 5, items 2 to 5): the pure parts, no rig needed. suite_s.py runs the steps and calls these to decide.

SUITE options (all default off, the soak is unchanged without them):
    abuse: on|off        SYN flood and fragment flood from cliw at the WAN (hping3), one window in the run
    applies: on|off      ten `dmzctl` applies (forward rule, DHCP reservation, VLAN link) under load on both nodes
    holders: N           held connections (0 = the default of the load profile: 20 soak, 15000 torture); 50000 is the TESTING.md figure
    flapstorm: on|off    a flap/reboot storm on the standby for `flapminutes` minutes (default 10), then the limiter assertions
    flapminutes: N       the storm's length

Every function takes and returns plain data (dicts, lists, numbers) so tests/test_rig_torture.py runs them without a rig.
"""
import json
import re

HOLDERS_MAX = 200000
RAMP_PER_SECOND = 500                    # stress.Holders connects 100 every 0.2 s tick
EPHEMERAL_PORTS = 28232                  # net.ipv4.ip_local_port_range default 32768-60999: one source IP can hold this many to one destination ip:port
ABUSE_SYN_S = 120
ABUSE_PAUSE_S = 30
ABUSE_FRAG_S = 120                       # half UDP fragments, half ICMP fragments
ABUSE_TOTAL_S = ABUSE_SYN_S + ABUSE_PAUSE_S + ABUSE_FRAG_S
ABUSE_SETTLE_S = 180                     # conntrack gets this long to come back to its baseline
APPLY_COUNT = 10
APPLY_GAP_S = 20
APPLIES_LEN_S = 600                      # planning figure for the ten applies under load
STORM_SETTLE_S = 120
ROLE_LIMIT_DEFAULT = 4                   # ha.damping.role_limit.changes (R-HA-30)
DIP_LIMIT_S = 5.0                        # docs/ci/TESTING.md torture 3
FAILOVER_LIMIT_S = 30.0                  # the existing HARD_LIMIT of suite_s
CT_TOLERANCE_PCT = 5.0
CT_TOLERANCE_ABS = 2000
FIRST_AT = 150


def on(v):
    return str(v).strip().lower() == "on"


def parse_opts(get):
    """`get(name, default)` is L.suite_opt. Returns the torture extras, clamped; `errors` lists what was refused."""
    errors = []
    holders = get("holders", 0)
    if not isinstance(holders, int) or holders < 0 or holders > HOLDERS_MAX:
        errors.append(f"holders {holders!r}: want 0 (profile default) to {HOLDERS_MAX}")
        holders = 0
    fm = get("flapminutes", 10)
    if not isinstance(fm, int) or fm < 1 or fm > 120:
        errors.append(f"flapminutes {fm!r}: want 1 to 120")
        fm = 10
    return {"abuse": on(get("abuse", "off")), "applies": on(get("applies", "off")), "holders": holders,
            "flapstorm": on(get("flapstorm", "off")), "flapminutes": fm, "errors": errors}


def any_extra(x):
    return bool(x["abuse"] or x["applies"] or x["flapstorm"])


def ramp_seconds(holders):
    return int(holders / RAMP_PER_SECOND) + 1


def needs_port_range(holders):
    """True when one source cannot hold that many connections to one destination with the default ephemeral range."""
    return holders > EPHEMERAL_PORTS - 2000


def conntrack_want(holders, churn_per_s=0):
    """nf_conntrack_max the DUT needs: each held connection is one entry through NAT, the churn adds a minute of TIME_WAIT-ish entries, plus 50 % headroom."""
    return int((holders + churn_per_s * 120 + 20000) * 1.5)


def plan(x, secs, failovers, holders):
    """The DUT timeline, sequential: [(offset s, kind, arg)] sorted by offset, and the tasks dropped for lack of time as [(kind, why)].
    Failovers sit where the soak puts them (FIRST_EVENT, EVENT_EVERY: 600 and then every 900 s); the extras go between them and run late, never
    overlapping, when the task before them took longer than planned."""
    first_event, every = 600, 900
    last = secs - 300
    ramp = ramp_seconds(holders)
    tasks, dropped = [], []
    if failovers:
        k = 0
        while first_event + k * every <= last:
            tasks.append((first_event + k * every, "failover", k))
            k += 1
    extras = []
    if x["applies"]:
        extras.append((max(FIRST_AT, ramp + 60), "applies", None, APPLIES_LEN_S))
    if x["abuse"]:
        extras.append((max(1000, ramp + 400), "abuse", None, ABUSE_TOTAL_S + ABUSE_SETTLE_S))
    if x["flapstorm"]:
        extras.append((max(1900, ramp + 1300), "flapstorm", None, x["flapminutes"] * 60 + STORM_SETTLE_S))
    for at, kind, arg, length in extras:
        if at + length > last:
            dropped.append((kind, f"needs {at + length} s of the {last} s before the last 5 minutes: raise `minutes`"))
        else:
            tasks.append((at, kind, arg))
    tasks.sort(key=lambda r: (r[0], r[1]))
    return tasks, dropped


# ------------------------------------------------------------------ nft counters
def parse_counters(ruleset):
    """Packets of the rules that count abuse, from `nft list table inet dmz`: drop_log's `counter drop` (what no rule accepted), the per-source ICMP
    meters (@icmp4_src, @icmp6_src; R-SEC-14) and the SSH meter (@ssh4_src). The ruleset has no SYN-specific or fragment-specific limiter: a SYN flood at a
    closed port and reassembled fragments end in drop_log, ICMP fragments in the ICMP meter."""
    out = {"drop_log": 0, "icmp4_src": 0, "icmp6_src": 0, "ssh4_src": 0}
    chain = None
    for ln in (ruleset or "").splitlines():
        m = re.match(r"\s*chain (\S+)", ln)
        if m:
            chain = m.group(1)
            continue
        c = re.search(r"counter packets (\d+)", ln)
        if not c:
            continue
        n = int(c.group(1))
        for meter in ("icmp4_src", "icmp6_src", "ssh4_src"):
            if "@" + meter in ln:
                out[meter] += n
                break
        else:
            if chain == "drop_log" and re.search(r"counter packets \d+ bytes \d+ drop\b", ln):
                out["drop_log"] += n
    return out


def counter_delta(before, after):
    """Per counter: after - before; a counter that went down (an apply recreated the table) counts as its new value."""
    d = {}
    for k in set(before) | set(after):
        b, a = before.get(k, 0), after.get(k, 0)
        d[k] = a - b if a >= b else a
    return d


def counters_moved(delta, floor=100):
    """The rate-limit counters moved: drop_log or a meter counted at least `floor` packets in the window."""
    return sum(max(0, v) for v in delta.values()) >= floor


# ------------------------------------------------------------------ CPU, conntrack
def cpu_busy_pct(a, b):
    """Busy percentage between two /proc/stat first lines ('cpu  user nice system idle iowait irq softirq steal ...')."""
    def parse(line):
        f = [int(x) for x in line.split()[1:9]]
        return sum(f), f[3] + f[4]
    ta, ia = parse(a)
    tb, ib = parse(b)
    if tb <= ta:
        return 0.0
    return round(100.0 * (1 - (ib - ia) / (tb - ta)), 1)


def ct_back(base, now):
    """Conntrack count is back at its baseline (5 % and 2000 entries of tolerance: the load keeps churning)."""
    return now <= base + max(CT_TOLERANCE_ABS, base * CT_TOLERANCE_PCT / 100.0)


# ------------------------------------------------------------------ verdicts
def mgmt_reachable(state):
    return state in ("open", "refused")


ABUSE_MGMT_PROBE_S = 10          # one probe per management address every 10 s = 6 new ssh connections a minute: under the firewall's 10 a minute per source (R-SEC-15)
ABUSE_LAN_TARGET = "192.168.17.1"  # the pair's LAN VIP (not the client-net gateway, which is beyond the pair and not routed on the shared-WAN rig)


def abuse_verdict(r):
    """r: {skip, delta, moved_floor, lan_sent, lan_lost, mgmt_base, mgmt_during[], hb_fail, hb_n, role_changes, state_before, state_after,
    cpu_peak, cpu_avg, ct_base, ct_end}. Returns [(id, ok, detail)]; a skip gives one SKIP row as (id, None, why)."""
    if r.get("skip"):
        return [("S.abuse", None, r["skip"])]
    out = []
    if r.get("state_before") == "BACKUP":      # the flood goes to the WAN address, which only the active node holds (runs 529 and 578)
        out.append(("S.abuse.counters", True, f"standby during the flood: its counters are not expected to move ({r['delta']})"))
    else:
        out.append(("S.abuse.counters", counters_moved(r["delta"], r.get("moved_floor", 100)), f"rate-limit/drop counters moved by {r['delta']}"))
    sent, lost = r.get("lan_sent", 0), r.get("lan_lost", 0)
    out.append(("S.abuse.lan", sent > 0 and lost <= max(1, int(sent * 0.05)), f"cli1 pinged the LAN address {sent} times during the flood, {lost} lost (want at most 5 %)"))
    during = r.get("mgmt_during") or []
    bad = [s for s in during if not mgmt_reachable(s)]
    if mgmt_reachable(r.get("mgmt_base")):
        ok = bool(during) and len(bad) <= max(1, int(len(during) * 0.1))
        det = f"management path (ens18, tcp/22 from cliw): baseline {r.get('mgmt_base')}, {len(during)} probes during, {len(bad)} unreachable"
    else:
        ok = r.get("hb_n", 0) > 0 and r.get("hb_fail", 0) <= max(1, int(r.get("hb_n", 0) * 0.1))
        det = f"management path: tcp/22 baseline {r.get('mgmt_base')} (not usable as a probe); coordinator heartbeats {r.get('hb_n')}, failed {r.get('hb_fail')}"
    out.append(("S.abuse.mgmt", ok, det))
    out.append(("S.abuse.noflip", r.get("role_changes") == 0 and r.get("state_before") == r.get("state_after"),
                f"role changes {r.get('role_changes')} (want 0), HA state {r.get('state_before')} -> {r.get('state_after')}"))
    out.append(("S.abuse.cpu", r.get("cpu_peak") is not None, f"DUT CPU during the flood: peak {r.get('cpu_peak')} %, mean {r.get('cpu_avg')} % (recorded, not a limit)"))
    out.append(("S.abuse.conntrack", ct_back(r.get("ct_base", 0), r.get("ct_end", 0)), f"conntrack {r.get('ct_base')} before, {r.get('ct_end')} {ABUSE_SETTLE_S} s after at most"))
    return out


def lost_inside(times, windows, slack=10.0):
    """How many loss timestamps fall inside any (start, end) window, widened by `slack` s."""
    return sum(1 for t in times if any(a - slack <= t <= b + slack for a, b in windows))


def worst_outage_in(gaps, t0, windows, slack=5.0):
    """The longest probe outage that overlaps a window. gaps: [(start offset s, length s)] from stress.Prober.outages(), offsets from t0 (wall)."""
    worst = 0.0
    for off, ln in gaps:
        a, b = t0 + off, t0 + off + ln
        if any(a <= w1 + slack and b >= w0 - slack for w0, w1 in windows):
            worst = max(worst, ln)
    return worst


def apply_plan(n=APPLY_COUNT):
    """The n applies, state-consistent: every forward added is removed, every VLAN link added is removed. [(kind, arg)] with kind in fwd-add, fwd-rm,
    dhcp, vlan-add, vlan-rm (a rule change, a DHCP change and a VLAN add, as docs/ci/TESTING.md torture 3 names them)."""
    base = [("fwd-add", 0), ("dhcp", 0), ("vlan-add", None), ("fwd-rm", 0), ("dhcp", 1), ("fwd-add", 1), ("vlan-rm", None), ("dhcp", 2), ("fwd-rm", 1), ("dhcp", 3)]
    out = []
    while len(out) < n:
        out += base
    out = out[:n]
    open_fwd = {a for k, a in out if k == "fwd-add"} - {a for k, a in out if k == "fwd-rm"}
    for a in sorted(open_fwd):                      # a truncated plan still ends clean
        out.append(("fwd-rm", a))
    if sum(1 for k, _ in out if k == "vlan-add") > sum(1 for k, _ in out if k == "vlan-rm"):
        out.append(("vlan-rm", None))
    return out


def applies_verdict(rows, lost, windows, worst_dip):
    """rows: [(kind, rc, seconds)] of the applies. lost: held connections lost inside an apply window. worst_dip: longest probe outage near one."""
    bad = [r for r in rows if r[1] not in (0, "skip")]
    ran = [r for r in rows if r[1] != "skip"]
    return [("S.applies.rc", bool(ran) and not bad, f"{len(ran)} applies ran ({len(rows) - len(ran)} skipped), failed {[(r[0], r[1]) for r in bad]}, slowest {max((r[2] for r in ran), default=0):.0f} s"),
            ("S.applies.hold", lost == 0, f"{lost} held connections lost inside an apply window ({len(windows)} windows, R-APPLY hold ruleset: want 0)"),
            ("S.applies.dip", worst_dip < DIP_LIMIT_S, f"longest probe outage near an apply {worst_dip:.1f} s (want < {DIP_LIMIT_S:.0f} s)")]


def role_limit_from(doc):
    """The configured role_limit.changes from the guard's settings JSON (/etc/dmz/ha-guard.json), else the documented default."""
    try:
        v = int(((doc or {}).get("role_limit") or {}).get("changes"))
        return v if v > 0 else ROLE_LIMIT_DEFAULT
    except (TypeError, ValueError):
        return ROLE_LIMIT_DEFAULT


def storm_actions(vip_mode, rounds):
    """The storm's cycle on the standby, repeated `rounds` times: link flaps of the HA interface, a keepalived restart, a guard restart and (vip pair
    only) a bounce of the standby (keepalived stopped 15 s, then started)."""
    cycle = ["flap", "keepalived", "guard"] + (["bounce"] if vip_mode else [])
    return [cycle[i % len(cycle)] for i in range(rounds)]


def damper_held(p, alarms):
    """R-HA-25: one reading of the HA link's damper shows the suppression (flapping, or AL-HA-25 raised). alarms is the JSON text of the alarm list."""
    return bool(p) and (bool(p.get("flapping")) or "AL-HA-25" in (alarms or ""))


def damper_seen(paths, alarms):
    """True when any reading taken after a flap round shows the suppression. The verdict cannot rest on a reading at the end of the storm: the storm
    restarts the guard (and the damper lives in its memory), and the penalty decays, so the last reading may be a fresh damper (report-25)."""
    return any(damper_held(p, a) for p, a in zip(paths, alarms))


def storm_verdict(changes, limit, states, rate_reset_rc, alarm_after_reset):
    """changes: role changes of both nodes together during the storm. states: the two nodes' HA state at the end."""
    masters = sorted(s for s in states if s).count("MASTER")
    return [("S.flapstorm.limit", changes <= limit, f"role changes during the storm, both nodes: {changes} (R-HA-30: at most {limit} per window)"),
            ("S.flapstorm.one-master", masters == 1, f"exactly one MASTER at the end: {states}"),
            ("S.flapstorm.rate-reset", rate_reset_rc == 0 and not alarm_after_reset, f"`dmzctl ha rate-reset` rc={rate_reset_rc}, AL-HA-30 still raised afterwards: {alarm_after_reset}")]


def dumps(o):
    return json.dumps(o, sort_keys=True)
