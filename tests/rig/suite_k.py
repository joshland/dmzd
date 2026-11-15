#!/usr/bin/env python3
"""Phase K: the DHCP/DNS storm (docs/TESTING.md "DHCP/DNS storm"; docs/RIG-CAMPAIGN-2026-11.md stage 9). Ids are `K.<n>.*`; every check cites its requirement id.
First run: rig-sa, run 319 (docs/TESTING.md "Known limits"). The thresholds below say why each is what it is.

Fixture (as phase N; blocks are barriers, every node walks the whole list):
  rig-suite.yml (main rig):  hosta + hostb = the vip-ha pair, cli1 the storm client, cliw the coordinator
  rig-sa-suite.yml (sa rig): the shared-ha pair behind the fake ISP (phase W's sw0/fixture/sw1 blocks, manual takeback), the same roles
  The config is rigcfg.k_pair: schema 2, lease names registered in DNS, the LAN is 192.168.16.0/20 with a 3579-address pool and a 180 s lease time.

    K1  baseline (both nodes: daemon RSS, dnsdist counters, names table; cli1: DNS latency with no load) and the pool is big enough
    K2  the storm (cli1, tests/rig/dhcpstorm.py): K_COUNT clients with serialized MACs and names (storm00001..), a full DORA each, K_RATE a second, while a probe
        asks the zone name and an upstream name and a tracker times how long a lease takes to resolve (R-DNSN-4); then K_DUP more MACs ask for names that are taken
    K3  both nodes: Kea and the names table hold every lease (the standby by replication), collisions kept as superseded (R-DNSN-12), the hashes are equal (R-DNSN-3),
        the burst cost few dnsdist reloads (R-DNSN-4) and none failed
    K4  both nodes: dnsdist's counters over the storm: no SERVFAIL, timeouts, ACL drops or refusals, the backend is up, the `dmz` rule was hit
    K5  cli1: every serialized name resolves to its lease (the master through the VIP, the standby by its own address, R-DNSN-5), latency during and after the storm
    K6  both nodes: RSS before and after (dmzd, kea, dnsdist, knot, the names unit's peak against R-DNSN-10), the pair converged, Kea HA still hot-standby
    K7  cli1 releases 60 % of the leases (DHCPRELEASE): those names go away within K_RELEASE_LIMIT s, a released first holder hands its name to the collision loser (R-DNSN-12)
    K8  the rest expire (lease time 180 s): the names are gone K_EXPIRE_SLACK s after the last expiry (R-DNSN-2 rule 2), on the VIP and in both tables
    K9  the relayed storm (dhcp-helper on cli1, giaddr 10.200.N.1): the DUT serves rigcfg.k_pair's relay subnets and routes back via cli1 (Q-DHCP-2, R-DHCP-10, R-DHCP-11)

Block ids: gate0 sw0 fixture apply sw1 haup clients settle dnsup k1-base k1-probe k2-storm k3-pair k4-dnsdist k5-verify k6-pair k7-release k7-pair k8-expire k8-pair k9-vipsetup k9-relay k9-dut final.
`only K: k1-base k2-storm k3-pair` (tests/rig/SUITE) restricts a run, after the setup blocks. Local rehearsal without a rig: tests/test_rig_suite_k.py and tests/test_rig_dhcpstorm.py.
"""
import contextlib
import math
import os
import random
import json
import re
import socket
import subprocess
import threading
import time

import dhcpstorm as S
import dnsprobe as P
import rigcfg
import rigprofile
import suite_b as B
import suite_n as N
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
DOM = N.DOM
LAN = N.LAN                                           # the LAN VIP: the clients' resolver and DHCP server
REAL = N.REAL
SA = rigprofile.PROFILE == "sa"
NAMES_UNIT = N.NAMES_UNIT
UPSTREAM = "example.com"                              # the same upstream name phase A resolves (A.N1): Knot has it after the first query
ZONE_NAME = f"client1.{DOM}"                          # the reservation's name: dnsdist's own data (R-DNS-6), the same Lua path the lease names take
RELAY_SUPPORTED = True                                # Q-DHCP-2 decided A (R-DHCP-10): the DUT renders the relay subnets of rigcfg.k_pair, so K9 runs

# ---- sizes (SUITE options `k.count: 3000` etc. override them, as the soak options of phase S)
K_COUNT = L.suite_opt("k.count", 2000)                # clients; the pool has 3579 addresses and K_DUP more leases follow
K_RATE = L.suite_opt("k.rate", 200)                   # clients started per second: 2000 leases in about 10 s, "hundreds of leases in a few seconds". Run 319 at 400/s lost 3.15 % (offer latency p95 4.1 s: Kea with the HA hook and a hook fork per lease saturates); `k.rate: 400` reproduces it (docs/TESTING.md, known limits)
K_CONCURRENCY = 400                                   # in flight at once: about one second of the rate, so a slow Kea shows as latency, not as a pile-up
K_DUP = 20                                            # clients that ask for the names of storm00001..storm00020, a few seconds after the first holders
K_DUP_GAP = 3.0                                       # seconds between the storm and the collision cohort: `since` has one-second resolution (R-DNSN-12 part 2)
K_RELEASE_MOD = (0, 1, 2)                             # idx % 5 in this set is released in K7: 60 %
K9_PROBE = 100                                       # clients of the first relayed probe: none acked = stop with diagnostics (run 319: 2000 'no offer')
K_RELAYS = rigcfg.K_RELAYS                            # fictional remote subnets of the relayed storm (K9)

# ---- thresholds (initial values; the first run tunes them, and says which it needed)
K_ST = bool(L.suite_opt("k.st", 0))                         # experiment: Kea without multi-threading (duplicate addresses in a storm, runs 399 to 408)
K_VIPEXP = bool(L.suite_opt("k.vipexp", 0))              # the Q-DHCP-3 experiment (ip_nonlocal_bind=1, Kea on the VIP): off unless the suite says `k.vipexp: 1`
K_RELEASE_RATE = L.suite_opt("k.release_rate", 200)      # DHCPRELEASE per second: the unpaced burst of 1188 overran Kea's receive buffer, 77 processed (run 354)
K_RATE_FLOOR = 60.0                                   # leases/s over the whole run: the owner wants hundreds in a few seconds; Kea with the HA hook and a script hook per lease is the unknown
K_ACKED_MIN_PCT = 99.5                                # share of clients that must end with a lease: a storm must not lose clients, retries (3) cover a lost packet
K_DORA_P99_S = 5.0                                    # the 99th percentile of a DORA: two retransmit rounds (timeout 2 s) at most
K_LAG_EVERY = 20                                      # every 20th client is tracked from its ACK to the first answer of its name
K_LAG_P95_S = 12.0                                    # R-DNSN-4: a burst longer than MaxWait (10 s) rebuilds about every 10 s, so the lag of an ACK is uniform over 0..10 s (p50 5, p95 9.5) plus the push; run 319: p50 4.5 s p95 10.4 s max 11 s. N2.resolve's 5 s is for ONE lease, not a burst
K_LAG_MAX_S = 15.0                                    # R-DNSN-4 MaxWait is 10 s after the first change of a burst, plus the push, plus the 0.25 s polling step and slack
K_LAG_DRAIN = 30.0                                    # seconds after the storm the tracker keeps waiting for its last names
K_ZONE_P99_MS = 250.0                                 # zone name during the storm: dnsdist answers it itself; Kea, the hook forks and the probe share two or three cores
K_UPSTREAM_P99_MS = 1500.0                            # upstream name during the storm: Knot answers from its cache (warmed first) but the box is busy; a cold lookup is above this
K_AFTER_P99_MS = 100.0                                # after the storm: the box is idle again, so the lease names, the zone name and the cached upstream name are all quick
K_TIMEOUT_PCT = 1.0                                   # queries with no answer within 1 s, in percent of the queries of a tag
K_SERVFAIL_MAX = 0                                    # dnsdist answers SERVFAIL only with no backend up (R-DNS-3 item 3): none is acceptable
K_RELOAD_PER_10S = 1                                  # R-DNSN-4: a burst is one rebuild, at most one per MaxWait (10 s) while it lasts
K_RELOAD_SLACK = 4                                    # plus the first build, the count check and the standby's replication catching up
K_STANDBY_LIMIT = 60.0                                # the standby's Kea gets the leases by HA replication and its names daemon sees the lease file (N2.watch: 6 s for one lease)
K_RELEASE_LIMIT = 30.0                                # R-DNSN-4: the release hook events share one debounce (at most 10 s) and one reload
K_EXPIRE_SLACK = 20.0                                 # R-DNSN-2 rule 2: the table's timer is armed for the earliest expiry; a debounce and a push come after it
K_POOL_MIN = 3500                                     # the pool must hold the storm and the collision cohort (rigcfg.K_RANGE has 3579)
K_RSS_LIMIT_KB = {"dnsdist": 128 * 1024, "kea-dhcp4": 256 * 1024, "dmzd": 96 * 1024, "kresd": 256 * 1024, "knotd": 256 * 1024}     # allowed growth; recorded, tuned after the first run
K_NAMES_PEAK_BYTES = 48 * 1024 * 1024                 # R-DNSN-10: MemoryMax of the names unit
K_QUERY_WORKERS = 4


# ------------------------------------------------------------------ pure helpers (tests/test_rig_suite_k.py)
def parse_dump_stats(text):
    """dnsdist `dumpStats()` (several `name value` cells a line) -> {name: float}."""
    return {m.group(1): float(m.group(2)) for m in re.finditer(r"([a-z][a-z0-9-]*)\s+(-?\d+(?:\.\d+)?)(?=\s|$)", text or "")}


def parse_servers(text):
    """dnsdist `showServers()` -> [{name, address, state, qps, queries, drops, lat}] (lat None for `-`)."""
    out = []
    for ln in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S+)\s+(\S+:\d+)\s+(\S+)\s+([\d.]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+([\d.]+)\s+([\d.]+|-)", ln)
        if m:
            out.append({"name": m.group(2), "address": m.group(3), "state": m.group(4).lower(), "qps": float(m.group(5)), "queries": int(m.group(9)),
                        "drops": int(m.group(10)), "lat": None if m.group(12) == "-" else float(m.group(12))})
    return out


def parse_rules(text):
    """dnsdist `showRules()` -> {rule name: matches}."""
    out = {}
    for ln in (text or "").splitlines():
        m = re.match(r"^\s*\d+\s+(\S+)\s+(\d+)\s", ln)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def parse_dhcp_leases(text):
    """`dmzctl dhcp leases` -> [{ip, mac, host, state}] (HOSTNAME `-` is ""; the host is the first label)."""
    rows = []
    for ln in (text or "").splitlines():
        f = ln.split()
        if len(f) >= 4 and re.match(r"^\d+\.\d+\.\d+\.\d+$", f[0]) and re.match(r"^[0-9a-f:]{17}$", f[1]):
            rows.append({"ip": f[0], "mac": f[1], "host": "" if f[2] == "-" else f[2].split(".")[0].lower(), "state": f[3]})
    return rows


def parse_pool(text):
    """`dmzctl dhcp status` -> (assigned, total) from `pool  <assigned>/<total> addresses assigned`, or None."""
    m = re.search(r"^pool\s+(\d+)/(\d+) addresses assigned", text or "", re.M)
    return (int(m.group(1)), int(m.group(2))) if m else None


def zone_pool_total(conf_text):
    """The number of addresses in the pools of the zone's own subnet (the Kea subnet with id 1, R-DHCP-4), from kea-dhcp4.conf, or 0 when unreadable."""
    import ipaddress
    try:
        subs = json.loads(conf_text)["Dhcp4"]["subnet4"]
    except (ValueError, KeyError, TypeError):
        return 0
    zone = [x for x in subs if x.get("id") == 1] or subs[:1]
    n = 0
    for sub in zone:
        for pl in sub.get("pools", []):
            a, _, b = pl.get("pool", "").partition("-")
            try:
                n += int(ipaddress.ip_address(b.strip())) - int(ipaddress.ip_address(a.strip())) + 1
            except ValueError:
                pass
    return n


def parse_ha(text):
    """`dmzctl dhcp status` -> {role, state, peer_state, in_touch} from `HA  <role> state=<s>; peer <name> state=<s> in-touch=<bool>`, or None."""
    m = re.search(r"^HA\s+(\S+) state=(\S+?);\s+peer \S+ state=(\S+) in-touch=(\w+)", text or "", re.M)
    return {"role": m.group(1), "state": m.group(2), "peer_state": m.group(3), "in_touch": m.group(4).lower() == "true"} if m else None


def stat_delta(before, after, key):
    """The growth of one dnsdist counter over the storm (0 when either snapshot lacks it)."""
    if key not in before or key not in after:
        return 0.0
    return after[key] - before[key]


def reload_limit(storm_seconds, per_10s=K_RELOAD_PER_10S, slack=K_RELOAD_SLACK):
    """R-DNSN-4: the most dnsdist reloads a burst of this length may cost."""
    return int(math.ceil(max(storm_seconds, 1.0) / 10.0) * per_10s + slack)


def name_owner(holders, released):
    """R-DNSN-12: `holders` is the MACs that asked for one name, first holder first; `released` the MACs whose lease has ended. The first holder that still has its
    lease keeps (or takes over) the name; None when nobody does. -> the owning MAC or None."""
    for mac in holders:
        if mac not in released:
            return mac
    return None


def expected_names(main_rows, dup_rows, released, domain=DOM):
    """{name: ip or None} after `released` (a set of MACs) left: a name whose every holder is gone is None (NXDOMAIN). main_rows and dup_rows are
    dhcpstorm.lease_table rows; the collision cohort asked later, so it holds the name behind the main client."""
    holders, ip = {}, {}
    for r in list(main_rows) + list(dup_rows):
        holders.setdefault(r["hostname"], []).append(r["mac"])
        ip[r["mac"]] = r["ip"]
    out = {}
    for host, macs in holders.items():
        o = name_owner(macs, released)
        out[f"{host}.{domain}"] = ip[o] if o else None
    return out


def judge_latency(summary, p99_ms, timeout_pct=K_TIMEOUT_PCT, servfail_max=K_SERVFAIL_MAX):
    """(ok, detail) for one tag's dnsprobe.summarize(): no SERVFAIL beyond the stated number, timeouts under the stated percent, the 99th percentile under the limit."""
    n = summary["n"]
    if not n:
        return False, "no query was answered or sent"
    pct = 100.0 * summary["timeouts"] / n
    p99 = summary["lat_ms"]["p99"]
    ok = summary["servfail"] <= servfail_max and pct <= timeout_pct and p99 is not None and p99 <= p99_ms
    return ok, (f"{n} queries, rcodes {summary['rcodes']}, {summary['timeouts']} timeouts ({pct:.2f}% limit {timeout_pct}%), latency ms p50 {summary['lat_ms']['p50']} "
                f"p95 {summary['lat_ms']['p95']} p99 {p99} max {summary['lat_ms']['max']} (p99 limit {p99_ms:.0f})")


def judge_lag(lags, unresolved):
    """(ok, detail) for the ACK-to-answer times in seconds of the tracked clients: none unresolved, p95 and max within the limits."""
    if not lags and not unresolved:
        return False, "no client was tracked"
    v = sorted(lags)
    p95 = P.percentile(v, 0.95)
    mx = v[-1] if v else None
    ok = not unresolved and p95 is not None and p95 <= K_LAG_P95_S and mx <= K_LAG_MAX_S
    return ok, (f"{len(v)} names resolved {unresolved} not, seconds from ACK to the first answer: p50 {P.percentile(v, 0.5)} p95 {p95} max {mx} "
                f"(limits p95 {K_LAG_P95_S}, max {K_LAG_MAX_S})")


def rss_judge(before, after, limits=K_RSS_LIMIT_KB):
    """RSS in kB per daemon before and after -> (problems [str], table str). A daemon that did not run in both snapshots is not judged."""
    probs, rows = [], []
    for name, lim in limits.items():
        b, a = before.get(name, 0), after.get(name, 0)
        if not b or not a:
            continue
        rows.append(f"{name} {b // 1024}->{a // 1024} MiB")
        if a - b > lim:
            probs.append(f"{name} RSS grew {(a - b) // 1024} MiB over the storm (limit {lim // 1024})")
    return probs, ", ".join(rows) or "no daemon in both snapshots"


# ------------------------------------------------------------------ the tracker: how long does a lease take to resolve
class LagTracker(threading.Thread):
    """Every K_LAG_EVERY-th client, from its ACK on, is asked for every `step` seconds until its name answers its address; the lag is the time from the ACK to that
    answer (clock: time.monotonic, the storm's clock). This is the DNS timing of R-DNSN-4 under load: the debounce is a trailing 1.5 s but at most 10 s for a burst."""

    def __init__(self, server, clients, every=K_LAG_EVERY, step=0.25, ns_ctx=None, domain=DOM):
        super().__init__(daemon=True)
        self.server, self.clients, self.every, self.step, self.domain = server, clients, every, step, domain
        self.ns_ctx = ns_ctx or (lambda: contextlib.nullcontext())
        self.lags, self.pending, self.seen = [], {}, 0
        self.stopping = threading.Event()
        self.deadline = None
        self.never_acked = 0

    def run(self):
        with self.ns_ctx():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            while True:
                n = len(self.clients)
                while self.seen < n:
                    c = self.clients[self.seen]
                    self.seen += 1
                    if c.idx % self.every == 0:
                        self.pending[c.idx] = c
                for idx, c in list(self.pending.items()):
                    if c.t_ack is None:
                        continue
                    rcode, _ms, ans = P.query_once(s, self.server, f"{c.hostname}.{self.domain}", "A", 0.5)
                    if rcode == "NOERROR" and [a for t, a in ans if t == "A"] == [c.ip]:
                        self.lags.append(time.monotonic() - c.t_ack)
                        del self.pending[idx]
                waiting = [c for c in self.pending.values() if c.t_ack is not None]
                if self.stopping.is_set() and (not waiting or time.monotonic() > self.deadline):
                    return
                time.sleep(self.step)
        finally:
            s.close()

    def finish(self, drain=K_LAG_DRAIN):
        self.deadline = time.monotonic() + drain
        self.stopping.set()
        self.join(drain + 5)
        # a tracked client that never got a lease has no name to wait for (run 319: 2 of 100 were clients that failed 'no ack'): only acked ones count
        self.never_acked = sum(1 for c in self.pending.values() if c.t_ack is None)
        return list(self.lags), sum(1 for c in self.pending.values() if c.t_ack is not None)


# ------------------------------------------------------------------ node helpers
def console(lua):
    rc, out = L.sh(f"dnsdist -C /etc/dmz/dns-client.lua -c -e '{lua}'", timeout=30)
    return out if rc == 0 else ""


def dnsdist_snapshot():
    """dnsdist's counters, backends and rule hits through the console (the key file is read by dnsdist's own client config, never printed)."""
    return {"stats": parse_dump_stats(console("dumpStats()")), "servers": parse_servers(console("showServers()")), "rules": parse_rules(console("showRules()"))}


def rss_snapshot():
    import stress
    row = stress.sample_once()
    return {k[4:]: int(v or 0) for k, v in row.items() if k.startswith("rss_")}, row.get("load1")


def names_unit_memory():
    rc, out = L.sh(f"systemctl show {NAMES_UNIT} -p MemoryCurrent -p MemoryPeak")
    kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    num = lambda k: int(kv[k]) if kv.get(k, "").isdigit() else None  # noqa: E731
    return num("MemoryCurrent"), num("MemoryPeak")


def kea_leases(d, state="--active"):
    rc, out = d.dmzctl(["dhcp", "leases", state], timeout=120)
    return parse_dhcp_leases(out) if rc == 0 else []


def storm_rows(rows):
    return [r for r in rows if re.match(r"^storm\d{5}$", r["host"])]


def table_storm_rows(d):
    return [r for r in N.leases_of(d) if re.match(r"^storm\d{5}$", r["name"].split(".")[0])]


def ms(v):
    return "?" if v is None else f"{v / 1048576:.1f} MiB"


# ------------------------------------------------------------------ setup (as phase N, with the big LAN)
def k_apply(ctx):
    """The pair with rigcfg.k_pair: the VRRP secret, the guard's sync key, the apply, the pairing (Q-HA-28), the idempotent second apply."""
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
    ctx.data["base"] = rigcfg.k_pair(ctx.node, macs, shared=SA)
    rc, out = d.apply(ctx.data["base"], "apply")
    if rc:
        W.fail_gate(ctx, f"the apply failed on {ctx.node}")
        return
    if not L.pair_now(ctx, d):
        W.fail_gate(ctx, f"the pair did not pin on {ctx.node}")
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("K.apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'} {re.findall(r'^(?:installed|removed) (\S+)', out, re.M)[:6]}")
    if K_ST:      # experiment (suite option `k.st: 1`): Kea single-threaded, to see whether the duplicate addresses of K2 go away (runs 399 to 408: adjacent clients acked with one address)
        py = ("import json;p='/etc/kea/kea-dhcp4.conf';c=json.load(open(p));"
              "c['Dhcp4']['multi-threading']={'enable-multi-threading':False};open(p,'w').write(json.dumps(c,indent=2))")
        rc1, o1 = L.sh(f"python3 -c \"{py}\"")
        rc2, o2 = L.sh("systemctl restart kea-dhcp4; sleep 5; systemctl is-active kea-dhcp4", timeout=90)
        t.rec(f"K.st.{ctx.node}", "PASS" if rc1 == 0 and o2.strip().endswith("active") else "FAIL", f"info: Kea single-threaded for this run: edit rc={rc1}, kea-dhcp4 {o2.strip()[-40:]}")


# ------------------------------------------------------------------ K1: baseline
def k1_base(ctx):
    """Both nodes: what the storm is measured against. R-DNS-21 (dnsdist counters), R-DNSN-1 (the table), R-DHCP-4 (the pool)."""
    t, d = ctx.t, ctx.dut
    ctx.data["k_dd0"] = dnsdist_snapshot()
    ctx.data["k_rss0"], load = rss_snapshot()
    st = N.status_of(d) or {}
    ctx.data["k_st0"] = st
    rc, out = d.dmzctl(["dhcp", "status"])
    pool = parse_pool(out)
    zone_total = zone_pool_total(L.sh("cat /etc/kea/kea-dhcp4.conf")[1])     # `dhcp status` reports the first subnet's statistic, which is a relay subnet once k_pair has them (run 306: 241)
    if zone_total:
        pool = (pool[0] if pool else 0, zone_total)
    t.rec("K1.pool", "PASS" if pool and pool[1] >= K_POOL_MIN else "FAIL", f"R-DHCP-4: {ctx.node} Kea pool {pool} addresses (assigned/total; the storm and the collision cohort need {K_POOL_MIN})")
    srv = ctx.data["k_dd0"]["servers"]
    t.rec("K1.backend", "PASS" if srv and all(s["state"] == "up" for s in srv) else "FAIL", f"R-DNS-3 item 5: dnsdist backends {[(s['name'], s['state']) for s in srv] or 'unparsed'}")
    t.rec("K1.baseline", "PASS", f"info {ctx.node}: names {st.get('names')}, reloads {st.get('reloads')}, RSS kB {ctx.data['k_rss0']}, load1 {load}, "
          f"dnsdist queries {ctx.data['k_dd0']['stats'].get('queries')}")
    W.kv_put(ctx, f"k.names0.{ctx.node}", st.get("names") or 0)


def k1_probe(ctx):
    """cli1: DNS latency with no load: the zone name and the (warmed) upstream name."""
    t = ctx.t
    L.dig_until(LAN, UPSTREAM, ns=NS)                                   # a cold first lookup after the apply takes seconds (suite_a)
    p = P.Probe(LAN, {"zone": [ZONE_NAME], "upstream": [UPSTREAM]}, rate=100, workers=2, timeout=1.0, ns_ctx=lambda: L.in_ns(NS)).start()
    time.sleep(6)
    samples = p.stop()
    ctx.data["k_base_lat"] = {tag: P.summarize(samples, tag) for tag in ("zone", "upstream")}
    for tag, lim in (("zone", K_AFTER_P99_MS), ("upstream", K_AFTER_P99_MS)):
        ok, detail = judge_latency(ctx.data["k_base_lat"][tag], lim)
        t.rec(f"K1.latency-{tag}", "PASS" if ok else "FAIL", f"idle box, {tag} name: {detail}")


# ------------------------------------------------------------------ K2: the storm
def make_dup_clients(count, start=1_000_001):
    """The collision cohort: other MACs asking for the host names of storm00001..: R-DNSN-12."""
    cs = S.make_clients(count, start=start, mac_prefix="02:00:5b")
    for k, c in enumerate(cs, 1):
        c.hostname = S.hostname_for(k)
    return cs


def run_cohort(clients, rate=K_RATE, concurrency=K_CONCURRENCY, timeout=2.0, retries=3, build_kw=None, relayed=False):
    """One storm on cli1's LAN NIC (the transport is made inside netns lan). -> (result, Storm)."""
    with L.in_ns(NS):
        tr = S.BroadcastTransport("ens19", per_client_iface=relayed)
    try:
        st = S.Storm(tr, clients, rate, concurrency, timeout, retries, max_seconds=240.0, build_kw=build_kw or {})
        with L.in_ns(NS):                                    # the transport opens its send socket lazily: it must happen in cli1's client namespace (run 306: No such device)
            return st.run(), st
    finally:
        tr.close()


def k2_storm(ctx):
    """R-DNSN-4 and R-DNSN-12 under load: a probe and a lag tracker run through the storm, then the collision cohort comes."""
    t = ctx.t
    clients = S.make_clients(K_COUNT)
    ns_ctx = lambda: L.in_ns(NS)  # noqa: E731
    probe = P.Probe(LAN, {"zone": [ZONE_NAME], "upstream": [UPSTREAM]}, rate=100, workers=K_QUERY_WORKERS, timeout=1.0, ns_ctx=ns_ctx).start()
    tracker = LagTracker(LAN, clients, ns_ctx=ns_ctx)
    tracker.start()
    wall0 = time.time() - time.monotonic()
    t_start = time.time()
    res, st = run_cohort(clients)
    t_end = time.time()
    lags, unresolved = tracker.finish()
    during = probe.stop()
    print(S.report(res), flush=True)
    ctx.data.update(k_storm=st, k_res=res, k_wall0=wall0, k_during=during, k_t=(t_start, t_end))
    n = len(clients)
    pct = 100.0 * res["acked"] / n
    t.rec("K2.rate", "PASS" if res["leases_per_sec"] and res["leases_per_sec"] >= K_RATE_FLOOR else "FAIL",
          f"R-DHCP-3: {res['acked']} leases of {n} in {res['seconds_to_last_ack']} s to the last ACK = {res['leases_per_sec']} leases/s (floor {K_RATE_FLOOR}); "
          f"{res['leases_per_sec_ack_window']}/s from the first to the last ACK")
    t.rec("K2.acked", "PASS" if pct >= K_ACKED_MIN_PCT and not res["duplicate_addresses"] else "FAIL",
          f"{pct:.2f}% of the clients have a lease (floor {K_ACKED_MIN_PCT}%), failed {res['failed']} {res['fail_reasons']}, duplicate addresses {res['duplicate_addresses']} {res.get('duplicate_who') or ''}")
    t.rec("K2.loss", "PASS", f"info: discovers sent {res['discover_sent']}, offers lost {res['offers_lost']}, requests lost {res['requests_lost']}, NAKs {res['naks']}, stray replies {res['stray_replies']}")
    dora = res["dora_latency"]
    t.rec("K2.dora", "PASS" if dora["p99_ms"] is not None and dora["p99_ms"] <= K_DORA_P99_S * 1000 else "FAIL",
          f"DORA latency ms {dora} (p99 limit {K_DORA_P99_S * 1000:.0f}); offer latency {res['offer_latency']}")
    ok, detail = judge_lag(lags, unresolved)
    t.rec("K2.lag", "PASS" if ok else "FAIL", f"R-DNSN-4: {detail}; {tracker.never_acked} tracked clients never got a lease and are not counted")
    for tag, lim in (("zone", K_ZONE_P99_MS), ("upstream", K_UPSTREAM_P99_MS)):
        ok, detail = judge_latency(P.summarize(during, tag), lim)
        t.rec(f"K2.dns-{tag}", "PASS" if ok else "FAIL", f"R-DNS-12 during the storm, {tag} name: {detail}")
    # the collision cohort: R-DNSN-12, later than the first holders by a few seconds
    time.sleep(K_DUP_GAP)
    dups = make_dup_clients(K_DUP)
    dres, dst = run_cohort(dups, rate=0)
    ctx.data["k_dups"] = dst
    t.rec("K2.dup-leases", "PASS" if dres["acked"] == K_DUP else "FAIL", f"R-DNSN-12: {dres['acked']} of {K_DUP} other MACs asked for the names storm00001.. and got a lease")
    rows = S.lease_table(st.clients)
    ctx.data["k_main_rows"], ctx.data["k_dup_rows"] = rows, S.lease_table(dups)
    ack_wall = max(wall0 + c.t_ack for c in st.clients if c.t_ack is not None) if res["acked"] else time.time()
    ctx.data["k_last_ack_wall"] = max(ack_wall, time.time() - 1)
    W.kv_put(ctx, "k.acked", res["acked"])
    W.kv_put(ctx, "k.hosts", len({r["hostname"] for r in rows}))
    W.kv_put(ctx, "k.storm_s", round(time.time() - t_start, 1))      # the whole burst period: storm, the gap and the collision cohort (each is a burst of its own for the rebuild)
    W.kv_put(ctx, "k.dups", dres["acked"])
    W.kv_put(ctx, "k.t_end", t_end)


# ------------------------------------------------------------------ K3: the nodes after the storm
def k3_pair(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    acked = int(W.kv_get(ctx, "k.acked", 120) or 0)
    hosts = int(W.kv_get(ctx, "k.hosts", 5) or 0)
    storm_s = float(W.kv_get(ctx, "k.storm_s", 5) or 1)
    dups = int(W.kv_get(ctx, "k.dups", 5) or 0)
    names0 = int(W.kv_get(ctx, f"k.names0.{me}", 5) or 0)
    t0 = time.time()
    ok, secs = N.wait_for(lambda: len(storm_rows(kea_leases(d))) >= acked + dups, K_STANDBY_LIMIT if me == "hostb" else 30, 3)
    rows = storm_rows(kea_leases(d))
    t.rec("K3.kea-leases", "PASS" if ok else "FAIL",
          f"R-DHCP-7: {me}'s Kea has {len(rows)} active storm leases (want {acked} + {dups} collision clients) after {secs:.0f} s" + (" (the standby: HA replication)" if me == "hostb" else ""))
    ok, secs = N.wait_for(lambda: ((N.status_of(d) or {}).get("names") or 0) - names0 >= hosts, K_STANDBY_LIMIT, 3)
    st = N.status_of(d) or {}
    t.rec("K3.names", "PASS" if ok else "FAIL", f"R-DNSN-1: {me}'s table has {st.get('names')} names (want {names0} + {hosts} distinct storm names) after {secs:.0f} s; ledger {st.get('records')} records, {st.get('active')} active")
    ok, secs = N.wait_for(lambda: ((N.status_of(d) or {}).get("superseded") or 0) >= dups, 60, 3)
    t.rec("K3.superseded", "PASS" if ok else "FAIL", f"R-DNSN-12: {me} keeps the {dups} collision losers as superseded: {(N.status_of(d) or {}).get('superseded')} after {secs:.0f} s")
    # every table row is a lease Kea holds, with the name's address (a name and its address are never invented)
    kea_by_host = {}
    for r in rows:
        kea_by_host.setdefault(r["host"], set()).add(r["ip"])
    bad = [(r["name"], r["address"]) for r in table_storm_rows(d) if r["address"] not in kea_by_host.get(r["name"].split(".")[0], set())]
    t.rec("K3.table-vs-kea", "PASS" if not bad else "FAIL", f"R-DNSN-2: every storm name in {me}'s table is an address Kea leased to a client of that host name; {len(bad)} are not {bad[:3]}")
    ok, mine, theirs = N.hash_converge(ctx, "k3", 90)
    t.rec("K3.hash", "PASS" if ok else "FAIL", f"R-DNSN-3: both nodes publish the same table hash: {str(mine)[:12]} / {str(theirs)[:12]}")
    reloads = (st.get("reloads") or 0) - ((ctx.data.get("k_st0") or {}).get("reloads") or 0)
    lim = reload_limit(storm_s)
    t.rec("K3.reloads", "PASS" if reloads <= lim and not st.get("reload_failures") else "FAIL",
          f"R-DNSN-4: the burst of {storm_s:.0f} s cost {me} {reloads} dnsdist reloads (limit {lim}), failed {st.get('reload_failures')}")
    L.diag_private(t, f"k3.reloads.{me}", [f"journalctl -u {NAMES_UNIT} --since @{int(float(W.kv_get(ctx, 'k.t_end', 5) or time.time())) - int(storm_s) - 5} --no-pager | grep -i -E 'reload|rebuild|push|debounce|reconcile|count check' | tail -60"])
    rc, out = L.sh(f"journalctl -u kea-dhcp4 --since @{int(float(W.kv_get(ctx, 'k.t_end', 5) or time.time())) - int(storm_s) - 5} --no-pager | grep -c -E 'PACKET_DROP|ERROR|failed' || true", timeout=60)
    t.rec("K3.kea-log", "PASS", f"info: {out.strip()} Kea log lines with PACKET_DROP, ERROR or failed since the storm began on {me}")
    rc, out = L.sh("systemctl is-failed kea-dhcp4 dnsdist knot-resolver dmz-dnsnames; true")
    t.rec("K3.services", "PASS" if "failed" not in out else "FAIL", f"no unit failed on {me}: {out.split()}")


# ------------------------------------------------------------------ K4: dnsdist
def k4_dnsdist(ctx):
    """R-DNS-21: dnsdist's counters over the whole storm. The master serves the queries; the standby's must not have grown any error."""
    t = ctx.t
    before, after = ctx.data["k_dd0"], dnsdist_snapshot()
    ctx.data["k_dd1"] = after
    b, a = before["stats"], after["stats"]
    dq = stat_delta(b, a, "queries")
    t.rec("K4.queries", "PASS", f"info {ctx.node}: dnsdist queries +{dq:.0f}, self-answered +{stat_delta(b, a, 'self-answered'):.0f}, responses +{stat_delta(b, a, 'responses'):.0f}, "
          f"frontend-nxdomain +{stat_delta(b, a, 'frontend-nxdomain'):.0f}")
    for key, why in (("frontend-servfail", "R-DNS-3 item 3: SERVFAIL only with no backend up"), ("downstream-timeouts", "the backend (Knot) answered everything"),
                     ("acl-drops", "R-DNS-12: every client of the LAN is inside the ACL"), ("rule-refused", "R-DNS-12 rule 7: policy local is not set")):
        v = stat_delta(b, a, key)
        t.rec(f"K4.{key}", "PASS" if v <= (K_SERVFAIL_MAX if key == "frontend-servfail" else 0) else "FAIL", f"{why}: {ctx.node} {key} +{v:.0f}")
    srv_b = {s["name"]: s for s in before["servers"]}
    for s in after["servers"]:
        drops = s["drops"] - (srv_b.get(s["name"]) or {"drops": 0})["drops"]
        t.rec(f"K4.backend-{s['name']}", "PASS" if s["state"] == "up" and drops <= 0 else "FAIL",
              f"R-DNS-3 item 5: {ctx.node} backend {s['name']} {s['address']} is {s['state']}, queries {s['queries']}, drops +{drops}, latency {s['lat']} ms")
    hits = after["rules"].get("dmz", 0) - before["rules"].get("dmz", 0)
    master = ctx.node == "hosta"                  # both topologies start with hosta as the master (settle)
    t.rec("K4.rule-hits", "PASS" if (hits > 0 or not master) else "FAIL", f"R-DNS-12: the `dmz` rule matched +{hits} queries on {ctx.node} (rules {after['rules']}); there is no rate limit and no packet cache in the rendered dnsdist.conf (R-DNS-12)")
    # latency histogram of the dnsdist-side answers (informational: its bucket counters)
    buckets = {k: stat_delta(b, a, k) for k in ("latency0-1", "latency1-10", "latency10-50", "latency50-100", "latency100-1000", "latency-slow") if k in a}
    t.rec("K4.latency-buckets", "PASS", f"info {ctx.node}: dnsdist answer latency buckets (ms) {buckets}, latency-avg100 {a.get('latency-avg100')} us, avg1000 {a.get('latency-avg1000')} us")


# ------------------------------------------------------------------ K5: every name resolves
def k5_verify(ctx):
    """cli1: every serialized name resolves to its lease on the master (VIP) and on the standby (its own address): R-DNSN-4, R-DNSN-5; then the idle-box latency."""
    t = ctx.t
    main, dup = ctx.data["k_main_rows"], ctx.data["k_dup_rows"]
    expect = expected_names(main, dup, set())
    ns_ctx = lambda: L.in_ns(NS)  # noqa: E731
    out, wrong = P.resolve_all(LAN, expect, workers=8, timeout=1.0, ns_ctx=ns_ctx)
    sm = P.summarize(out)
    t.rec("K5.resolve-all", "PASS" if not wrong else "FAIL",
          f"R-DNSN-4: {len(expect)} serialized names asked at the VIP: {len(wrong)} wrong {wrong[:3]}; rcodes {sm['rcodes']}, timeouts {sm['timeouts']}, latency ms {sm['lat_ms']}")
    first = {f"{S.hostname_for(k)}.{DOM}": expect[f"{S.hostname_for(k)}.{DOM}"] for k in range(1, K_DUP + 1)}
    first_ok = all(first[n] == next(r["ip"] for r in main if r["hostname"] == n.split(".")[0]) for n in first)
    t.rec("K5.first-holder", "PASS" if first_ok and not [w for w in wrong if w[0] in first] else "FAIL",
          f"R-DNSN-12: the {K_DUP} contested names resolve to the first holder's address, not to the later MAC's")
    wrong_sb, secs, done = P.settle_names(REAL["hostb"], expect, K_STANDBY_LIMIT, workers=8, timeout=1.0, ns_ctx=ns_ctx)
    t.rec("K5.standby", "PASS" if not wrong_sb else "FAIL",
          f"R-DNSN-5: the standby's own dnsdist ({REAL['hostb']}) has all {len(expect)} names after {secs:.0f} s (limit {K_STANDBY_LIMIT:.0f}); {len(wrong_sb)} wrong {wrong_sb[:3]}")
    names = list(expect)
    random.shuffle(names)
    p = P.Probe(LAN, {"zone": [ZONE_NAME], "upstream": [UPSTREAM], "lease": names}, rate=300, workers=K_QUERY_WORKERS, timeout=1.0, ns_ctx=ns_ctx).start()
    time.sleep(15)
    samples = p.stop()
    ctx.data["k_after"] = samples
    for tag in ("zone", "upstream", "lease"):
        ok, detail = judge_latency(P.summarize(samples, tag), K_AFTER_P99_MS)
        t.rec(f"K5.latency-{tag}", "PASS" if ok else "FAIL", f"after the storm, {tag} names, 300 queries/s over 15 s: {detail}")
    during = P.summarize(ctx.data["k_during"], "upstream")["lat_ms"]
    after = P.summarize(samples, "upstream")["lat_ms"]
    t.rec("K5.upstream-recovery", "PASS", f"info: the upstream name p99 {during['p99']} ms during the storm, {after['p99']} ms after")


# ------------------------------------------------------------------ K6: memory and the pair
def k6_pair(ctx):
    t, d = ctx.t, ctx.dut
    after, load = rss_snapshot()
    probs, table = rss_judge(ctx.data["k_rss0"], after)
    t.rec("K6.rss", "PASS" if not probs else "FAIL", f"{ctx.node}: RSS before->after the storm: {table}; load1 {load}" + (f"; PROBLEMS {probs}" if probs else ""))
    cur, peak = names_unit_memory()
    t.rec("K6.names-footprint", "PASS" if peak is None or peak <= K_NAMES_PEAK_BYTES else "FAIL",
          f"R-DNSN-10: {NAMES_UNIT} on {ctx.node}: memory now {ms(cur)}, peak {ms(peak)} (MemoryMax {ms(K_NAMES_PEAK_BYTES)})")
    ok, text = L.wait_converged(d, within=120)
    t.rec("K6.converged", "PASS" if ok or ok is None else "FAIL", f"R-API-9: `dmzctl converged` on {ctx.node} after the storm: {ok} {str(text)[-160:]}")
    rc, out = d.dmzctl(["dhcp", "status"])
    ha = parse_ha(out)
    t.rec("K6.kea-ha", "PASS" if ha and ha["state"] in ("hot-standby", "load-balancing", "waiting") and ha["peer_state"] in ("hot-standby", "waiting") and ha["in_touch"] else "FAIL",
          f"R-DHCP-7: Kea HA on {ctx.node} after the storm: {ha} (in touch, hot-standby)")
    rc, doc = d.dmzctl(["doctor", "--json"])
    ex, findings = N.doctor_findings(doc)
    defects = [f for f in findings if f.get("level") == "defect"]
    t.rec("K6.doctor", "PASS" if not defects else "FAIL", f"{ctx.node}: doctor exit {ex}, defects {[(f.get('check'), f.get('alert')) for f in defects]}")


# ------------------------------------------------------------------ K7: release
def k7_release(ctx):
    """cli1: DHCPRELEASE for 60 % of the main clients; their names go away within K_RELEASE_LIMIT s; a released first holder of a contested name hands it to the loser."""
    t = ctx.t
    st, dst = ctx.data["k_storm"], ctx.data["k_dups"]
    elapsed = time.time() - ctx.data["k_last_ack_wall"]
    budget = rigcfg.K_LEASE_TIME - elapsed
    t.rec("K7.budget", "PASS" if budget > 40 else "FAIL", f"info: {elapsed:.0f} s since the last ACK, {budget:.0f} s left of the {rigcfg.K_LEASE_TIME} s lease time; under 40 s the release test is not valid")
    mine = lambda c: c.idx % 5 in K_RELEASE_MOD or c.idx <= K_DUP // 2    # noqa: E731  the contested first holders 1..10 are released too: the handover
    want = sum(1 for c in st.clients if c.state == S.BOUND and mine(c))
    with L.in_ns(NS):
        tr = S.BroadcastTransport("ens19")
    try:
        st.tr = tr
        with L.in_ns(NS):                                    # release() opens its send socket lazily: it too must happen in cli1's client namespace (run 319: K7 No such device)
            n = st.release_all(mine, rate=K_RELEASE_RATE)
    finally:
        tr.close()
    released = {c.mac for c in st.clients if c.state == S.RELEASED}
    ctx.data["k_released"] = released
    t.rec("K7.sent", "PASS" if n == want and n > 0 else "FAIL", f"R-DNSN-4: {n} DHCPRELEASE sent (want {want}: 60 % of the leased clients plus the contested first holders)")
    expect = expected_names(ctx.data["k_main_rows"], ctx.data["k_dup_rows"], released)
    ctx.data["k_expect_after_release"] = expect
    gone = sum(1 for v in expect.values() if v is None)
    handed = [n for n in expect if expect[n] and n.split(".")[0] in {S.hostname_for(k) for k in range(1, K_DUP // 2 + 1)}]
    W.kv_put(ctx, "k.remain", len(expect) - gone)
    W.kv_put(ctx, "k.remain_t", time.time())
    wrong, secs, done = P.settle_names(LAN, expect, K_RELEASE_LIMIT, workers=8, timeout=1.0, ns_ctx=lambda: L.in_ns(NS))
    t.rec("K7.names-gone", "PASS" if not wrong else "FAIL",
          f"R-DNSN-4: {gone} released names answer NXDOMAIN and the other {len(expect) - gone} keep their address, all within {secs:.1f} s of the release (limit {K_RELEASE_LIMIT:.0f}); "
          f"{len(wrong)} wrong {wrong[:3]}")
    t.rec("K7.handover", "PASS" if not [w for w in wrong if w[0] in handed] else "FAIL",
          f"R-DNSN-12: the first holders of storm00001..{K_DUP // 2:05d} were released: their {len(handed)} names resolve to the collision loser's address (R-DNSN-2 rule 3: the loser stays a candidate)")


def k7_pair(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    remain = int(W.kv_get(ctx, "k.remain", 120) or 0)
    names0 = int(W.kv_get(ctx, f"k.names0.{me}", 5) or 0)
    ok, secs = N.wait_for(lambda: ((N.status_of(d) or {}).get("names") or 0) - names0 == remain, K_RELEASE_LIMIT + K_STANDBY_LIMIT if me == "hostb" else K_RELEASE_LIMIT, 2)
    st = N.status_of(d) or {}
    t.rec("K7.table", "PASS" if ok else "FAIL", f"R-DNSN-4: {me}'s table has {st.get('names')} names after the release (want {names0} + {remain}) after {secs:.0f} s")
    ok, mine, theirs = N.hash_converge(ctx, "k7", 90)
    t.rec("K7.hash", "PASS" if ok else "FAIL", f"R-DNSN-3: both tables equal after the release: {str(mine)[:12]} / {str(theirs)[:12]}")


# ------------------------------------------------------------------ K8: expiry
def k8_expire(ctx):
    """cli1: wait for the last lease to expire (180 s after the last ACK), then every name must be gone within K_EXPIRE_SLACK s (R-DNSN-2 rule 2)."""
    t = ctx.t
    due = ctx.data["k_last_ack_wall"] + rigcfg.K_LEASE_TIME
    wait = due - time.time()
    print(f"K8: waiting {max(wait, 0):.0f} s for the last lease to expire", flush=True)
    if wait > 0:
        time.sleep(wait)
    expect = {n: None for n in expected_names(ctx.data["k_main_rows"], ctx.data["k_dup_rows"], set())}
    wrong, secs, done = P.settle_names(LAN, expect, K_EXPIRE_SLACK, workers=8, timeout=1.0, ns_ctx=lambda: L.in_ns(NS))
    t.rec("K8.names-gone", "PASS" if not wrong else "FAIL",
          f"R-DNSN-2 rule 2: every storm name is NXDOMAIN {secs:.1f} s after the last lease expired (limit {K_EXPIRE_SLACK:.0f}); {len(wrong)} still answer {wrong[:3]}")
    W.kv_put(ctx, "k.expired", "1")


def k8_pair(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    W.kv_get(ctx, "k.expired", 600)
    names0 = int(W.kv_get(ctx, f"k.names0.{me}", 5) or 0)
    ok, secs = N.wait_for(lambda: ((N.status_of(d) or {}).get("names") or 0) <= names0, K_EXPIRE_SLACK + 20, 2)
    st = N.status_of(d) or {}
    t.rec("K8.table", "PASS" if ok else "FAIL", f"R-DNSN-2 rule 2: {me}'s table is back to {st.get('names')} names (baseline {names0}) after {secs:.0f} s")
    if not ok:
        # which names are left, which leases Kea still has for them, and the node's clock (to Loki, [k8.left.<node>]): the K8 tail (run 399: 109 names on hosta)
        rows = N.leases_of(d) or []
        left = [r for r in rows if r["name"].startswith("storm")]
        L.sh("logger -t rig-diag", input="".join(f"[k8.left.{me}] {r['name']} {r['address']} {r['zone']} {r['source']}\n" for r in left[:40]) or f"[k8.left.{me}] none\n")
        L.diag_private(t, f"k8.kea.{me}", ["date +%s", "kea-admin lease4-dump -h 2>&1 | head -n 2", "tail -n 3 /var/lib/kea/kea-leases4.csv", "wc -l /var/lib/kea/kea-leases4.csv",
                                            "dmzctl dns status 2>&1 | head -n 20"])
    ok, mine, theirs = N.hash_converge(ctx, "k8", 90)
    t.rec("K8.hash", "PASS" if ok else "FAIL", f"R-DNSN-3: both tables equal after the expiry: {str(mine)[:12]} / {str(theirs)[:12]}")
    rows = storm_rows(kea_leases(d, "--active"))
    t.rec("K8.kea-active", "PASS" if not rows else "FAIL", f"R-DHCP-8: no storm lease is active in {me}'s Kea after the expiry: {len(rows)} are")
    after, load = rss_snapshot()
    probs, table = rss_judge(ctx.data["k_rss0"], after)
    t.rec("K8.rss", "PASS", f"info {me}: RSS before the storm -> after the names went away: {table} (judged in K6; this shows what is given back)")


# ------------------------------------------------------------------ K9: relayed
# Where the relay sends: the nodes' own addresses, not the VIP. Kea binds its udp socket to the interface's primary address only and the VIP is added later by
# keepalived (run 375: the relayed unicast to the VIP reached ens19 and Kea never saw it). A relay of an HA pair points at both nodes.
K9_SERVERS = ["192.168.17.2", "192.168.17.3"]      # both profiles: the node addresses are 192.168.17.2 and .3 (rigcfg.k_pair)


def k9_vipsetup(ctx):
    """Q-DHCP-3 experiment (rig only, undone in `final`): ip_nonlocal_bind = 1 and Kea listening on the VIP and the node's own address. Does Kea start on a node
    that does not hold the VIP, and is a relayed unicast to the VIP then served? The evidence goes to Loki as [k9.vip.<node>]; the pair publishes the result."""
    t, me = ctx.t, ctx.node
    own = "192.168.17.2" if me == "hosta" else "192.168.17.3"
    L.sh("sysctl -qw net.ipv4.ip_nonlocal_bind=1")
    py = ("import json;p='/etc/kea/kea-dhcp4.conf';c=json.load(open(p));"
          f"c['Dhcp4']['interfaces-config']['interfaces']=['ens19/{LAN}','ens19/{own}'];"
          "open(p,'w').write(json.dumps(c,indent=2))")
    L.sh("cp -n /etc/kea/kea-dhcp4.conf /etc/kea/kea-dhcp4.conf.k9bak")
    rc, out = L.sh(f"python3 -c \"{py}\"")
    rc2, out2 = L.sh("systemctl restart kea-dhcp4; sleep 4; systemctl is-active kea-dhcp4", timeout=60)
    active = out2.strip().splitlines()[-1:] == ["active"]
    L.diag_private(t, f"k9.vip.{me}", [
        "sysctl net.ipv4.ip_nonlocal_bind", "grep -n -A3 interfaces-config /etc/kea/kea-dhcp4.conf | head -n 10", "ip -br addr show ens19",
        "ss -uanp | grep -E ':67 ' | head -n 8", "journalctl -u kea-dhcp4 --since '1 min ago' --no-pager | grep -i -E 'socket|interface|address|error|fail|open' | tail -n 15"])
    t.rec(f"K9.vipsetup.{me}", "PASS" if rc == 0 and active else "FAIL",
          f"info: ip_nonlocal_bind=1, Kea interfaces ens19/{LAN} + ens19/{own}: edit rc={rc} {out[-80:]}; kea-dhcp4 active after restart: {active} ({out2.strip()[-120:]})")
    W.kv_put(ctx, f"k9.vip.{me}", "1" if active else "0")


def k9_relay(ctx):
    """The relayed storm (Q-DHCP-2, R-DHCP-10, R-DHCP-11). Kea answers a giaddr only inside a configured subnet: rigcfg.k_pair gives the DUT the subnets
    10.200.N.0/24 (N = 1..K_RELAYS) with the route back through cli1's LAN address, where dhcp-helper runs with one veth pair per fictional subnet; every
    acked client must hold an address of its own relay's subnet."""
    t = ctx.t
    if not RELAY_SUPPORTED:
        t.skip("K9.relay", "RELAY_SUPPORTED is off in suite_k.py: the relayed storm is not run")
        return
    import shutil
    if not shutil.which("dhcp-helper"):
        rc, out = L.sh("pacman -S --needed --noconfirm dhcp-helper", timeout=300)
        if rc:
            t.skip("K9.relay", f"dhcp-helper is not installed and pacman failed: {out[-160:]}")
            return
    # the real relay first: veth pairs rlNNN/rcNNN in netns lan, dhcp-helper -s <VIP> -i rl001 ...
    servers = K9_SERVERS
    if K_VIPEXP and str(W.kv_get(ctx, "k9.vip.hosta", 3)) == "1":      # the Q-DHCP-3 experiment ran: relay to the VIP, as the decision wants
        servers = [LAN]
    cmds, helper = S.relay_net_up_commands(K_RELAYS, servers)
    for c in cmds:
        L.sh(c, ns=NS)
    ok, out = L.systemd_run("rig-dhcp-helper", " ".join(helper), ns=NS, restart=True)
    t.rec("K9.helper", "PASS" if ok else "FAIL", f"dhcp-helper -s {','.join(servers)} on {K_RELAYS} relay interfaces: {out[-100:]}")
    time.sleep(2)
    # a first probe of K9_PROBE clients: if none is acked, say why (diagnostics to Loki) and stop, instead of 2000 timeouts
    probe = S.make_clients(K9_PROBE, start=2_000_001, prefix="relay", mac_prefix="02:00:5c", relays=K_RELAYS, iface_fmt="rc{n:03d}")
    cap = f"{L.STATE}/k9-tcpdump.txt"
    dump = subprocess.Popen(["ip", "netns", "exec", NS, "timeout", "12", "tcpdump", "-nn", "-e", "-c", "40", "-i", "any", "udp port 67 or udp port 68"],
                            stdout=open(cap, "w"), stderr=subprocess.STDOUT)
    cap2 = f"{L.STATE}/k9-tcpdump-ens19.txt"
    dump2 = subprocess.Popen(["ip", "netns", "exec", NS, "timeout", "12", "tcpdump", "-nn", "-e", "-c", "60", "-i", "ens19", "udp port 67"],
                             stdout=open(cap2, "w"), stderr=subprocess.STDOUT)
    time.sleep(1)
    pres, _ = run_cohort(probe, rate=50, timeout=2.0, retries=1, relayed=True)
    dump.wait(timeout=20)
    dump2.wait(timeout=20)
    if not pres["acked"]:
        L.diag_private(t, "k9.relay", [
            "systemctl status rig-dhcp-helper --no-pager -l | tail -20", "journalctl -u rig-dhcp-helper --no-pager | tail -40",
            "ip -br addr | head -30", "ip route | head -20", "ip neigh | head -20", "ip -s link show rl001; ip -s link show rc001", "sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.ens19.rp_filter net.ipv4.ip_forward",
            f"ping -c 2 -W 1 {LAN}", f"head -n 12 {cap}", f"cat {cap2}",
            "ss -ulnp | head -n 20", "nstat -az 2>/dev/null | grep -i -E 'InNoRoutes|InAddrErrors|InCsumErrors|InNoPorts|RcvbufErrors|InDelivers|InReceives|ReversePath' ",
            "sysctl net.ipv4.conf.rl001.accept_local net.ipv4.conf.rl001.rp_filter net.ipv4.conf.rl001.log_martians net.ipv4.conf.all.accept_local",
            "dmesg | tail -n 8", "which strace dhcp-helper; dhcp-helper --version 2>&1 | head -n 2; pacman -Q dhcp-helper"], ns=NS)
        # one relay on its own: is it the 100-interface list, or the packets?
        L.stop_unit("rig-dhcp-helper")
        L.systemd_run("rig-dhcp-helper", " ".join(["dhcp-helper", "-n"] + [x for sv in servers for x in ("-s", sv)] + ["-i", "rl001"]), ns=NS, restart=True)
        time.sleep(2)
        one = S.make_clients(5, start=2_200_001, prefix="relay", mac_prefix="02:00:5c", relays=1, iface_fmt="rc{n:03d}")
        ores, _ = run_cohort(one, rate=5, timeout=2.0, retries=1, relayed=True)
        t.rec("K9.single", "PASS", f"info: one relay (rl001 only), 5 clients: {S.report(ores)[:160]}")
        t.rec("K9.probe", "FAIL", f"0 of {K9_PROBE} relayed probe clients got a lease ({S.report(pres)[:200]}): the storm is not run; the evidence is in Loki ([k9.relay])")
        L.stop_unit("rig-dhcp-helper")
        for c in S.relay_net_down_commands(K_RELAYS):
            L.sh(c, ns=NS)
        return
    t.rec("K9.probe", "PASS", f"{pres['acked']} of {K9_PROBE} relayed probe clients got a lease")
    clients = S.make_clients(K_COUNT, start=2_100_001, prefix="relay", mac_prefix="02:00:5c", relays=K_RELAYS, iface_fmt="rc{n:03d}")
    try:
        res, _ = run_cohort(clients, relayed=True)
    finally:
        L.stop_unit("rig-dhcp-helper")
        for c in S.relay_net_down_commands(K_RELAYS):
            L.sh(c, ns=NS)
    t.rec("K9.storm", "PASS" if res["acked"] >= K_COUNT * K_ACKED_MIN_PCT / 100 else "FAIL", f"relayed storm through dhcp-helper over {res['relays']} fictional subnets: {S.report(res)}")
    wrong = [(c.relay, c.ip) for c in clients if c.ip and not c.ip.startswith(f"10.200.{c.relay}.")]
    t.rec("K9.subnets", "PASS" if not wrong else "FAIL", f"R-DHCP-10: every acked client holds an address of its relay's subnet 10.200.N.0/24: {len(wrong)} do not {wrong[:3]}")


def k9_cap(ctx):
    """K9, on both DUTs while cli1 probes: what arrives on ens19 from cli1's relay (udp 67 from 192.168.17.50), and the kernel's counters (to Loki, [k9.cap.<node>])."""
    t = ctx.t
    L.sh("sysctl -qw net.ipv4.conf.all.log_martians=1 net.ipv4.conf.ens19.log_martians=1")
    L.sh("nstat -n >/dev/null 2>&1")
    rc, out = L.sh("timeout 40 tcpdump -nn -e -c 30 -i ens19 'udp port 67 and host 192.168.17.50' 2>&1", timeout=60)
    L.diag_private(t, f"k9.cap.{ctx.node}", [
        "nstat -az 2>/dev/null | grep -i -E 'IpInAddrErrors|IpInDelivers|ReversePath|UdpNoPorts|UdpInErrors|RcvbufErrors|InNoRoutes' ",
        "sysctl net.ipv4.conf.ens19.rp_filter net.ipv4.conf.all.rp_filter", "dmesg | tail -n 6", "ip -s link show ens19 | head -n 8",
        "ip -br addr show ens19", "ss -uanp | grep -E ':67 ' | head -n 8"])
    L.sh("logger -t rig-diag", input="".join(f"[k9.cap.{ctx.node}] {ln}\n" for ln in ("$ tcpdump (rc=%s)" % rc, *out.splitlines()[-40:])))


def k9_dut(ctx):
    """K9 diagnosis on the DUT (to Loki, [k9.dut.<node>]): did Kea see the relayed packets, are the 10.200.N subnets rendered, does the way back exist, is udp 67 open."""
    t = ctx.t
    stats = ("python3 - <<'PY'\nimport json,socket\ns=socket.socket(socket.AF_UNIX);s.settimeout(3);s.connect('/run/kea/kea4-ctrl-socket')\n"
             "s.sendall(b'{\"command\":\"statistic-get-all\"}');d=b''\n"
             "while True:\n  c=s.recv(1<<20)\n  if not c: break\n  d+=c\n  try: json.loads(d);break\n  except ValueError: pass\n"
             "a=json.loads(d)['arguments']\nfor k in sorted(a):\n  if k.startswith('pkt4') or 'selection' in k or k.startswith('subnet[1]') or k.startswith('subnet[2]') :\n    print(k,a[k][0][0])\nPY")
    L.diag_private(t, f"k9.dut.{ctx.node}", [
        stats, "grep -c '10\\.200\\.' /etc/kea/kea-dhcp4.conf", "grep -n '\"subnet\": *\"10\\.200\\.[12]\\.' /etc/kea/kea-dhcp4.conf | head -4",
        "ip route get 10.200.1.1", "ip route | grep -c 10.200", "nft list ruleset | grep -n -i -E 'dport (67|\\{.*67)|bootps' | head",
        "journalctl -u kea-dhcp4 --since '10 min ago' --no-pager | grep -i -E 'subnet|relay|giaddr|10\\.200|drop' | tail -n 20"])


def k_end(ctx):
    L.sh("[ -f /etc/kea/kea-dhcp4.conf.k9bak ] && mv -f /etc/kea/kea-dhcp4.conf.k9bak /etc/kea/kea-dhcp4.conf; sysctl -qw net.ipv4.ip_nonlocal_bind=0")
    L.sh("systemctl start kea-dhcp4 dnsdist 2>/dev/null")
    ctx.t.rec("final.services", "PASS" if W.svc("dnsdist") and W.svc(NAMES_UNIT) else "FAIL", f"{ctx.node}: dnsdist and {NAMES_UNIT} active")


def c_end(ctx):
    pass


def blocks(sa=None):
    sa = SA if sa is None else sa
    G, pair = N.G, N.pair
    B_ = []
    if sa:
        B_ += [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
               G("fixture", {"cliw": W.w_fixture}, 300),
               G("apply", {"hosta": k_apply, "hostb": k_apply, "cliw": W.w_prep}, 1500),
               G("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, 600),
               G("clients", {"cli1": N.n_clients}, 420),
               G("settle", {"hosta": N.settle("K.pre"), "hostb": N.settle("K.pre")}, 420)]
    else:
        B_ += [Block("gate0", {"cliw": N.gate0}, timeout=60),
               G("apply", {"hosta": k_apply, "hostb": k_apply, "cliw": B.w_prep}, 1500),
               G("haup", {"hosta": N.n_haup, "hostb": N.n_haup}, 300),
               G("clients", {"cli1": N.n_clients}, 420)]
    B_ += [
        G("dnsup", pair(N.n_dnsup), 240),
        G("k1-base", pair(k1_base), 120),
        G("k1-probe", {"cli1": k1_probe}, 90),
        G("k2-storm", {"cli1": k2_storm}, 600),
        G("k3-pair", pair(k3_pair), 420),
        G("k4-dnsdist", pair(k4_dnsdist), 120),
        G("k5-verify", {"cli1": k5_verify}, 420),
        G("k6-pair", pair(k6_pair), 420),
        G("k7-release", {"cli1": k7_release}, 240),
        G("k7-pair", pair(k7_pair), 300),
        G("k8-expire", {"cli1": k8_expire}, 600),
        G("k8-pair", pair(k8_pair), 600),
        *([G("k9-vipsetup", pair(k9_vipsetup), 200)] if K_VIPEXP else []),
        G("k9-relay", {"cli1": k9_relay, "hosta": k9_cap, "hostb": k9_cap}, 600),
        G("k9-dut", pair(k9_dut), 120),
        G("final", {"hosta": k_end, "hostb": k_end, "cli1": c_end}, 120),
    ]
    return B_
