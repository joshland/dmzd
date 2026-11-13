#!/usr/bin/env python3
"""The time-service blocks TM1 to TM4 (docs/spec/time.md R-TIME-5 to R-TIME-15, Q-TIME-1; the plan is tests/rig/TIME). WRITTEN, NOT RUN.

They are blocks of phase N (suite_n.blocks calls blocks() here), where the schema 2 documents are already applied (rigcfg.n_pair, rigcfg.n_single: both carry
`time.servers` = the coordinators, rigcfg.time_servers), a LAN client holds a lease, and the pair settles back to hosta MASTER after each block. Ids are `N.TM<n>.*`.

    TM1  chronyd runs and is synchronised to a coordinator on every DUT (not `Not synchronised`, stratum 1..9; a shared-WAN standby is one more: 10), doctor
         has `time.sync` ok and no AL-TIME-1 (R-TIME-13). Then the coordinators' chrony stops: the node that has its own sources (every DUT, on rig-sa the
         active node) raises the defect AL-TIME-1 (the unreachable sources are forced with `chronyc burst`: chrony's own back-off would take minutes), and
         when the coordinator serves again the finding clears.
    TM2  a LAN client asks for DHCP option 42 and gets the zone's service address (the VIP under HA, R-TIME-7), and an SNTP query to it answers with a sane time.
         Variants (an apply each): `lan.ntp.enabled: false` -> no option 42, UDP 123 to the box gets no answer (R-TIME-5, R-TIME-9); plus
         `lan.dhcp.ntp_servers: [<coordinator>]` -> the lease carries exactly that and the box still does not answer (R-TIME-8). The DNAT variant of tests/rig/TIME
         (R-TIME-10) is not here: the schema has no LAN-side DNAT key to set it with.
    TM3  rig-sa only (R-TIME-11, R-TIME-12): the MASTER's sources are sa-isp and not the VIP, the BACKUP's only the LAN VIP (the follower file) and it is synchronised
         to the MASTER; `dmzctl ha maintenance on` on the MASTER swaps the roles within 90 s; with `lan.ntp.enabled: false` the BACKUP still follows (R-TIME-12).
    TM4  the WAN side never answers NTP (R-TIME-6): cliw (the WAN peer) sends client packets to every DUT address, nothing comes back, the ruleset has no
         `udp dport 123` rule that names a WAN or underlay interface, and the drop_log counter rises for the probe.
"""
import json
import re
import time

import rigcfg
import rigprofile
import rigtime as RT
import suite_b as B
import suite_w as W
import suitelib as L
from suitelib import Block

NS = L.NETNS
SA = rigprofile.PROFILE == "sa"
DUTS = ("hosta", "hostb") if SA else ("hosta", "hostb", "hostc")
SERVICE = {"hosta": "192.168.17.1", "hostb": "192.168.17.1", "hostc": "192.168.88.1"}       # the zone's service address: the LAN VIP of the pair, hostc's own address
CLIENT_DUTS = {"cli1": "hosta", "cli2": "hostc"}
LAN_VIP = "192.168.17.1"
OPT42_PARAMS = (1, 3, 6, 15, 28, 42, 51, 58, 59)          # dhcpc's default parameter request list plus 42 (Kea sends an option only when it is asked for)
OUTAGE_S = 150                                            # how long the coordinators' chrony stays down
CLOCK_SLACK = 1.0                                         # TM2: the box's time within a second of the client's


# ------------------------------------------------------------------ pure judges (tests/test_rig_time.py)
def doctor_time(text):
    """`dmzctl doctor --json` -> (exit, the `time.sync` finding or None, [AL-TIME-1 findings])."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return None, None, []
    fs = [f for f in doc.get("findings") or [] if isinstance(f, dict)]
    return doc.get("exit"), next((f for f in fs if f.get("check") == "time.sync"), None), [f for f in fs if f.get("alert") == "AL-TIME-1"]


def ntp_rule_lines(ruleset):
    """The rules of an nft ruleset that match UDP port 123."""
    return [ln.strip() for ln in (ruleset or "").splitlines() if re.search(r"\bdport 123\b", ln)]


def wan_ntp_rules(ruleset, wan_names):
    """R-TIME-6: the UDP 123 rules that match a WAN, underlay or tunnel interface; there must be none. Only `iifname` matches count."""
    out = []
    for ln in ntp_rule_lines(ruleset):
        for m in re.finditer(r'iifname (?:\{([^}]*)\}|"([^"]*)")', ln):
            names = re.findall(r'"([^"]+)"', m.group(1) or "") or [m.group(2)]
            if any(n in wan_names or n.startswith(("wg", "wan", "he-")) for n in names):
                out.append(ln)
                break
    return out


def drop_log_packets(chain_text):
    """The packet count of the drop_log chain's `counter packets N bytes M drop` rule (suite_a G4), None when it is not there."""
    m = re.search(r"counter packets (\d+) bytes \d+ drop", chain_text or "")
    return int(m.group(1)) if m else None


def stratum_ok(tr, follower=False):
    """TM1: a stratum the rig can produce: the coordinators serve stratum 8 (`local stratum 8`), so a node synced to one is 9, a shared-WAN standby behind the active node 10."""
    return bool(tr) and tr["synced"] and 1 <= tr["stratum"] <= (10 if follower else 9)


def lan_servers(node):
    """The sources a DUT lists in its config (time.servers); a shared-WAN standby has the LAN VIP instead (R-TIME-11)."""
    return rigcfg.time_servers(node)


# ------------------------------------------------------------------ helpers
def tracking_now():
    return RT.parse_tracking(L.sh("chronyc -c tracking", timeout=15)[1])


def sources_now():
    return RT.parse_sources(L.sh("chronyc -n -c sources", timeout=15)[1])


def role_of(d):
    st, _ = B.ha_state(d)
    return st


def is_follower(ctx):
    """True on a shared-WAN standby (R-TIME-11): it follows the active node, so it has no source of its own. Only rig-sa has one."""
    return SA and role_of(ctx.dut) != "MASTER"


def burst():
    L.sh("chronyc burst 4/4", timeout=15)


def doctor_of(ctx):
    rc, out = ctx.dut.dmzctl(["doctor", "--json"])
    return doctor_time(out)


def nudge_until(fn, within, every=10):
    """(value, seconds): fn() is true within `within` s; a chrony burst is asked for before each try (its back-off is minutes after a source was lost)."""
    t0 = time.time()
    while True:
        burst()
        v = fn()
        if v:
            return v, time.time() - t0
        if time.time() - t0 >= within:
            return None, time.time() - t0
        time.sleep(every)


def put(ctx, k, v):
    W.kv_put(ctx, k, v)


def get(ctx, k, timeout=120):
    return W.kv_get(ctx, k, timeout)


# ------------------------------------------------------------------ TM1
def d_tm1(ctx):
    """R-TIME-3, R-TIME-13: chronyd is active, synchronised to a coordinator, and doctor agrees."""
    t, me = ctx.t, ctx.node
    follower = is_follower(ctx)
    ctx.data["tm.follower"] = follower
    t.rec("TM1.active", "PASS" if L.sh("systemctl is-active chronyd.service")[1] == "active" else "FAIL", f"R-TIME-3 {me}: chronyd.service is active")
    ok, secs, tr = RT.wait_sync(L.sh, 90)
    t.rec("TM1.sync", "PASS" if ok and stratum_ok(tr, follower) else "FAIL",
          f"R-TIME-13 {me}: synchronised after {secs:.0f}s, stratum {tr and tr['stratum']} (1..{10 if follower else 9}), reference {tr and tr['name']} {tr and tr['refid']}, offset {tr and tr['offset']}")
    want = set(lan_servers(me)) | ({LAN_VIP} if SA else set())
    rows = sources_now()
    got = RT.reachable_to(rows, want)
    t.rec("TM1.source", "PASS" if got else "FAIL",
          f"R-TIME-2 {me}: a configured source answers (wanted one of {sorted(want)}); sources {[(r['addr'], r['state'], r['reach']) for r in rows]}")
    exit_code, fin, alerts = doctor_of(ctx)
    t.rec("TM1.doctor", "PASS" if fin and fin.get("level") == "ok" and not alerts else "FAIL",
          f"R-TIME-13 {me}: doctor time.sync {fin and fin.get('level')}, AL-TIME-1 {len(alerts)}, exit {exit_code}: {(fin or {}).get('text', '')[:120]}")


def w_outage(ctx):
    """The coordinator's chrony stops for OUTAGE_S seconds (its clock stays; only the NTP source goes), then serves again."""
    t = ctx.t
    rc, out = L.sh("systemctl stop chronyd.service", timeout=30)
    put(ctx, "tm1.stopped", "1" if rc == 0 else "0")
    t.rec("TM1.coord-stop", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: chronyd stopped for {OUTAGE_S}s: {out[-80:]}")
    try:
        time.sleep(OUTAGE_S)
    finally:                                      # never leave the rig without its time source, whatever happened above
        rc, out = L.sh("systemctl start chronyd.service", timeout=30)
        t.rec("TM1.coord-start", "PASS" if rc == 0 else "FAIL", f"{ctx.node}: chronyd started again: {out[-80:]}")


def d_outage(ctx):
    """Within the outage a node that has its own sources is told by doctor that no source answers (a warning: chrony holds its last synchronisation for minutes, AL-TIME-1 is for Not synchronised and the orphan fallback); a shared-WAN standby follows the active node, which is orphaned, so it is not asked."""
    t, me = ctx.t, ctx.node
    if get(ctx, "tm1.stopped", 60) != "1":
        t.rec("TM1.outage", "FAIL", f"{me}: the coordinator did not stop its chronyd")
        return
    if ctx.data.get("tm.follower"):
        t.skip("TM1.outage", f"{me}: a shared-WAN standby follows the active node (R-TIME-11); the active node is the one that must raise AL-TIME-1")
        return

    def raised():
        _, fin, alerts = doctor_of(ctx)
        ctx.data["tm.finding"] = fin
        return (fin or {}).get("level") in ("warn", "defect") and "0 of" in (fin or {}).get("text", "") or bool(alerts)
    ok, secs = nudge_until(raised, OUTAGE_S - 20, every=8)
    fin = ctx.data.get("tm.finding") or {}
    t.rec("TM1.outage", "PASS" if ok else "FAIL",
          f"R-TIME-13 {me}: doctor said so {secs:.0f}s into the outage (a warning, or AL-TIME-1 if chrony lost its sync): {fin.get('level')} {fin.get('text', '')[:140]}")


def d_recover(ctx):
    """The coordinator serves again: chrony is asked for bursts until it synchronises, and doctor's finding clears."""
    t, me = ctx.t, ctx.node
    ok, secs = nudge_until(lambda: (lambda tr: tr and tr["synced"] and not tr["local"])(tracking_now()), 150)
    t.rec("TM1.recover", "PASS" if ok else "FAIL", f"{me}: synchronised again {secs:.0f}s after the coordinator is back")
    ctx.dut.time_settled = True
    def cleared():
        _, f, a = doctor_of(ctx)
        ctx.data["tm.cleared"] = (f, a)
        return bool(f and f.get("level") == "ok" and not a)
    nudge_until(cleared, 90, every=8)             # the finding clears once chrony's reach register shows an answer
    fin, alerts = ctx.data.get("tm.cleared") or (None, [])
    t.rec("TM1.cleared", "PASS" if fin and fin.get("level") == "ok" and not alerts else "FAIL", f"R-TIME-13 {me}: AL-TIME-1 is gone: {fin and fin.get('level')} {len(alerts)}")


# ------------------------------------------------------------------ TM2
def lease_opt42(ctx, tid, host):
    """A fresh lease with option 42 requested (the client's own random MAC; released by the caller). -> the Lease or None (and a FAIL)."""
    import dhcpc
    try:
        ls, secs = L.lease_retry("ens19", dhcpc.random_mac(), hostname=host, ns=NS, total=120, params=OPT42_PARAMS)
    except dhcpc.DhcpError as ex:
        ctx.t.rec(f"{tid}.lease", "FAIL", f"{ctx.node}: no lease: {ex}")
        return None
    return ls


def release(ls):
    import dhcpc
    if ls is not None:
        with L.in_ns(NS):
            try:
                dhcpc.release(ls)
            except (OSError, dhcpc.DhcpError):
                pass


def c_tm2_on(ctx):
    """R-TIME-7: option 42 is the zone's service address; the box answers an NTP query on it."""
    t, me = ctx.t, ctx.node
    dut = CLIENT_DUTS[me]
    want = SERVICE[dut]
    ls = lease_opt42(ctx, "TM2", f"tm2-{me}")
    if ls is None:
        return
    try:
        t.rec("TM2.option42", "PASS" if ls.ntp == [want] else "FAIL", f"R-TIME-7 {me}: the lease carries option 42 {ls.ntp} (want [{want!r}], the zone's service address)")
        with L.in_ns(NS):
            r = RT.sntp_query(want, timeout=2.0, tries=3)
        ok = bool(r) and 1 <= r["stratum"] <= 15 and abs(r["offset"]) < CLOCK_SLACK
        t.rec("TM2.answer", "PASS" if ok else "FAIL", f"R-TIME-5 {me}: an SNTP query to {want} answers {r}")
    finally:
        release(ls)


def mutate(ctx, tid, fn):
    """Apply fn(cfg) to the node's running document; the previous one is kept for d_restore. A failure silences nothing else."""
    ctx.data.setdefault("tm.old", ctx.dut.load())
    old = ctx.dut.mutate(tid, fn)
    return old is not None


def d_ntp_off(ctx):
    """R-TIME-5: `lan.ntp.enabled: false` on the zone."""
    def fn(cfg):
        cfg["lan"].setdefault("ntp", {})["enabled"] = False
    ok = mutate(ctx, "TM2.off", fn)
    ctx.t.rec("TM2.off.applied", "PASS" if ok else "FAIL", f"{ctx.node}: lan.ntp.enabled: false applied")


def c_tm2_off(ctx):
    """R-TIME-9: no option 42 for a zone that does not serve time; R-TIME-5: UDP 123 to the box gets no answer."""
    t, me = ctx.t, ctx.node
    want = SERVICE[CLIENT_DUTS[me]]
    ls = lease_opt42(ctx, "TM2.off", f"tm2off-{me}")
    if ls is None:
        return
    try:
        t.rec("TM2.off.option42", "PASS" if not ls.ntp else "FAIL", f"R-TIME-9 {me}: the lease has no option 42 when the zone does not serve time: {ls.ntp}")
        with L.in_ns(NS):
            r = RT.sntp_query(want, timeout=2.0, tries=2)
        t.rec("TM2.off.silent", "PASS" if r is None else "FAIL", f"R-TIME-5 {me}: UDP 123 to {want} gets no answer: {r}")
    finally:
        release(ls)


def d_ntp_servers(ctx):
    """R-TIME-8: the admin's own option 42, always honoured: the zone does not serve time and lists a coordinator."""
    own = rigcfg.time_servers(ctx.node)[0]
    ctx.data["tm.own"] = own

    def fn(cfg):
        cfg["lan"].setdefault("ntp", {})["enabled"] = False
        cfg["lan"].setdefault("dhcp", {})["ntp_servers"] = [own]
    ok = mutate(ctx, "TM2.srv", fn)
    ctx.t.rec("TM2.srv.applied", "PASS" if ok else "FAIL", f"{ctx.node}: lan.dhcp.ntp_servers [{own}] with the zone's serving off applied")


def c_tm2_srv(ctx):
    t, me = ctx.t, ctx.node
    dut = CLIENT_DUTS[me]
    own = rigcfg.time_servers(dut)[0]
    ls = lease_opt42(ctx, "TM2.srv", f"tm2srv-{me}")
    if ls is None:
        return
    try:
        t.rec("TM2.srv.option42", "PASS" if ls.ntp == [own] else "FAIL", f"R-TIME-8 {me}: the lease carries exactly the admin's list {ls.ntp} (want [{own!r}])")
        with L.in_ns(NS):
            r = RT.sntp_query(SERVICE[dut], timeout=2.0, tries=2)
        t.rec("TM2.srv.silent", "PASS" if r is None else "FAIL", f"R-TIME-10 {me}: the box still does not serve time to the zone: {r}")
    finally:
        release(ls)


def d_restore(ctx):
    """The document N had before TM2 (and TM3's variant) is back, and a further apply changes nothing."""
    old = ctx.data.pop("tm.old", None)
    if old is None:
        ctx.t.skip("TM2.restored", f"{ctx.node}: nothing was changed")
        return
    rc, _ = ctx.dut.apply(old, "TM2.restore")
    rc2, out, dt = ctx.dut.ansible()
    m = re.search(r"changed=(\d+)", out)
    ctx.t.rec("TM2.restored", "PASS" if rc == 0 and rc2 == 0 and m and m.group(1) == "0" else "FAIL", f"{ctx.node}: the earlier document is back, a further apply changes={m.group(1) if m else '?'}")


# ------------------------------------------------------------------ TM3 (rig-sa)
def d_tm3_before(ctx):
    """R-TIME-11: the MASTER lists the configured source, the BACKUP only the LAN VIP and is synchronised with the MASTER as reference."""
    t, me = ctx.t, ctx.node
    role = ctx.data["tm.role0"] = role_of(ctx.dut)
    srcs = lan_servers(me)
    if role == "MASTER":
        ok, secs, tr = RT.wait_sync(L.sh, 90)
        addrs = RT.source_addrs(sources_now())
        t.rec("TM3.master.sources", "PASS" if set(srcs) <= set(addrs) and LAN_VIP not in addrs else "FAIL", f"R-TIME-11 {me} (MASTER): sources {addrs}, want {srcs} and not the VIP {LAN_VIP}")
        put(ctx, "tm3.master", me)
        put(ctx, "tm3.master.stratum", str(tr["stratum"]) if tr else "?")
        return
    master = get(ctx, "tm3.master", 120)
    mstr = get(ctx, "tm3.master.stratum", 30)
    ok, secs, tr = RT.wait_sync(L.sh, 90)
    addrs = RT.source_addrs(sources_now())
    t.rec("TM3.backup.sources", "PASS" if addrs == [LAN_VIP] else "FAIL", f"R-TIME-11 {me} (BACKUP): its only source is the LAN VIP: {addrs}")
    fo = L.sh("cat /run/dmz/chrony-sources.d/dmz.sources", timeout=10)[1]
    body = [ln for ln in fo.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]   # the file starts with the "dmzd from ... do not edit" comment
    t.rec("TM3.backup.file", "PASS" if body and body[0].split()[0] == "server" and LAN_VIP in body[0] else "FAIL", f"R-TIME-11 {me}: /run/dmz/chrony-sources.d/dmz.sources is the follower file: {' / '.join(body)[:80]}")
    want = int(mstr) + 1 if mstr and mstr.isdigit() else None
    t.rec("TM3.backup.sync", "PASS" if ok and tr and tr["refid"] == RT.refid_of(LAN_VIP) and (want is None or tr["stratum"] == want) else "FAIL",
          f"R-TIME-11 {me}: synchronised ({ok}) to the active node through the VIP, reference {tr and tr['refid']} (want {RT.refid_of(LAN_VIP)}), stratum {tr and tr['stratum']} (the MASTER {master}'s plus one: {want})")


def d_tm3_fail(ctx):
    """A forced failover: the MASTER goes into maintenance; within 90 s its sources are the VIP and the new MASTER's are the configured list."""
    t, me = ctx.t, ctx.node
    role0 = ctx.data.get("tm.role0")
    if role0 == "MASTER":
        ctx.dut.dmzctl(["ha", "maintenance", "on"])
    want_role = "MASTER" if role0 == "BACKUP" else "BACKUP"
    st = B.wait_state(ctx.dut, "FAULT" if role0 == "MASTER" else "MASTER", 60)
    ctx.t.rec("TM3.swap.state", "PASS" if st == ("FAULT" if role0 == "MASTER" else "MASTER") else "FAIL", f"{me}: was {role0}, now {st}")
    srcs = lan_servers(me)

    def swapped():
        addrs = RT.source_addrs(sources_now())
        return (set(srcs) <= set(addrs) and LAN_VIP not in addrs) if role0 == "BACKUP" else (addrs == [LAN_VIP])
    ok, secs = nudge_until(swapped, 90, every=5)
    t.rec("TM3.swap.sources", "PASS" if ok else "FAIL",
          f"R-TIME-11 {me}: within 90 s the roles of the time sources swapped (now {want_role}-like): {secs:.0f}s, sources {RT.source_addrs(sources_now())}")
    ok2, secs2, tr = RT.wait_sync(L.sh, 90)
    t.rec("TM3.swap.sync", "PASS" if ok2 else "FAIL", f"R-TIME-11 {me}: synchronised again {secs2:.0f}s after the swap ({tr and tr['name']})")


def d_tm3_back(ctx):
    """Maintenance off on whichever node was put into it; the caller's `settle` brings the pair back to hosta MASTER."""
    ctx.dut.dmzctl(["ha", "maintenance", "off"])


def d_ntp_off_follow(ctx):
    """R-TIME-12: with `lan.ntp.enabled: false` the standby still follows (the `HA peer: ntp follower` rule and `allow <peer_lan>/32`)."""
    def fn(cfg):
        cfg["lan"].setdefault("ntp", {})["enabled"] = False
    ok = mutate(ctx, "TM3.off", fn)
    t, me = ctx.t, ctx.node
    t.rec("TM3.off.applied", "PASS" if ok else "FAIL", f"{me}: lan.ntp.enabled: false applied on the shared-WAN pair")
    peer = ctx.dut.load()["ha"]["peer_lan"]
    conf = L.sh("cat /etc/chrony.conf", timeout=10)[1]
    rules = L.sh("nft list chain inet dmz input", timeout=20)[1]
    t.rec("TM3.off.allow", "PASS" if f"allow {peer}/32" in conf else "FAIL", f"R-TIME-12 {me}: chrony.conf has `allow {peer}/32` for the standby")
    t.rec("TM3.off.rule", "PASS" if "HA peer: ntp follower" in rules and f"ip saddr {peer}" in rules else "FAIL", f"R-TIME-12 {me}: the input chain has the `HA peer: ntp follower` rule for {peer}")


def d_tm3_off_check(ctx):
    t, me = ctx.t, ctx.node
    if role_of(ctx.dut) == "MASTER":
        t.rec("TM3.off.master", "PASS", f"{me} is the MASTER and serves the standby")
        return
    ok, secs, tr = RT.wait_sync(L.sh, 90)
    addrs = RT.source_addrs(sources_now())
    t.rec("TM3.off.follows", "PASS" if ok and addrs == [LAN_VIP] else "FAIL", f"R-TIME-12 {me} (BACKUP): still synchronised through the VIP with serving off ({ok}, {secs:.0f}s), sources {addrs}")


# ------------------------------------------------------------------ TM4
def probe_targets():
    """Every address of a DUT that the WAN peer can reach: its own WAN (or underlay) address, and the WAN VIP of the vip-ha pair."""
    out = [L.ip_of(n) for n in DUTS]
    if not SA:
        out.append(L.VIP_WAN)
    return out


def w_tm4(ctx):
    """R-TIME-6: cliw, the WAN peer, sends NTP client packets to every DUT address."""
    t = ctx.t
    for n in DUTS:                                # the DUTs have read their drop_log counter first
        get(ctx, f"tm4.ready.{n}", 90)
    answers = {a: RT.sntp_query(a, timeout=1.5, tries=4) for a in probe_targets()}
    put(ctx, "tm4.probed", "1")
    t.rec("TM4.silent", "PASS" if not any(answers.values()) else "FAIL", f"R-TIME-6 {ctx.node}: no DUT address answers NTP from the WAN side: {answers}")


def d_tm4(ctx):
    t, me = ctx.t, ctx.node
    wan = {"ens18", "wan0"}
    rules = L.sh("nft list ruleset", timeout=30)[1]
    bad = wan_ntp_rules(rules, wan)
    t.rec("TM4.rules", "PASS" if not bad else "FAIL", f"R-TIME-6 {me}: no `udp dport 123` rule matches the WAN or underlay interface: {bad[:2]} ({len(ntp_rule_lines(rules))} NTP rules in all)")
    d0 = drop_log_packets(L.sh("nft list chain inet dmz drop_log", timeout=20)[1])
    put(ctx, f"tm4.ready.{me}", "1")
    get(ctx, "tm4.probed", 120)
    time.sleep(3)
    d1 = drop_log_packets(L.sh("nft list chain inet dmz drop_log", timeout=20)[1])
    t.rec("TM4.dropped", "PASS" if d0 is not None and d1 is not None and d1 > d0 else "FAIL", f"R-TIME-6 {me}: the drop_log counter rose for the probe: {d0} -> {d1}")


# ------------------------------------------------------------------ the blocks
def blocks(G, pair, settle, sa):
    """The TM blocks for phase N's list. G wraps a block in phase N's gate, pair maps one function to hosta and hostb, settle(label) is phase N's settle
    (a function of ctx, back to hosta MASTER). Entries for hostc and cli2 are dropped on the sa rig by the caller."""
    def duts(fn):
        return {n: fn for n in DUTS}

    def cli(fn):
        return {"cli1": fn, "cli2": fn}
    B_ = [
        G("tm1-sync", duts(d_tm1), 300),
        G("tm1-outage", {**duts(d_outage), "cliw": w_outage}, 360),
        G("tm1-recover", duts(d_recover), 420),
        G("tm2-on", cli(c_tm2_on), 240),
        G("tm2-off-set", duts(d_ntp_off), 900),
        G("tm2-off", cli(c_tm2_off), 240),
        G("tm2-srv-set", duts(d_ntp_servers), 900),
        G("tm2-srv", cli(c_tm2_srv), 240),
        G("tm2-restore", duts(d_restore), 900),
    ]
    if sa:
        B_ += [G("tm3-before", pair(d_tm3_before), 420),
               G("tm3-fail", pair(d_tm3_fail), 300),
               G("tm3-back", pair(d_tm3_back), 120),
               G("tm3-settle", pair(settle("TM3.post")), 420),
               G("tm3-off-set", pair(d_ntp_off_follow), 900),
               G("tm3-off", pair(d_tm3_off_check), 300),
               G("tm3-restore", pair(d_restore), 900)]
    B_.append(G("tm4-wan", {**duts(d_tm4), "cliw": w_tm4}, 300))
    return B_
