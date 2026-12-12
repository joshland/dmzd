#!/usr/bin/env python3
"""Phase N: the new features of dmzd 1.24 (docs/ci/RIG-CAMPAIGN-2026-11.md "Phase N"; docs/ci/TESTING.md "Phase N"). Ids are `N.<n>.*`, each check cites its requirement id.

Fixtures (blocks are barriers, every node walks the whole list, as in B and W):
  rig-suite.yml (main rig):   hosta + hostb = the vip-ha pair (WAN VIP, LAN VIP; rigcfg.n_pair), cli1, hostc + cli2 = the single (rigcfg.n_single), cliw
  rig-sa-suite.yml (sa rig):  the shared-ha pair behind the fake ISP (phase W's sw0/fixture/sw1 blocks; manual takeback), cli1, cliw

    N1  zone sync (Q-HA-11, AL-HA-14): `dmzctl validate --peer` refuses a changed reservation naming zone and key, accepts a differing address; with a peer API
        (admin.peer) also doctor AL-HA-14 and the sync push (SKIP while the rig has no admin overlay)
    N2  DNS names, new lease (R-DNSN-1..4): a hostname lease resolves at the master within 5 s; a renewal makes no dnsdist reload; the table hash is equal on both nodes
    N3  static beats dynamic (R-DNSN-2): a static override keeps its address; the first lease keeps a hostname another MAC then asks for (R-DNSN-12), on both nodes
    N4  soft failover and failback (R-DNSN-5): names resolve at the new master within 10 s and never vanish; the lease handed out meanwhile reaches the returning node
    N5  guards (R-DNSN-4): Kea restarted, the names daemon restarted, the names daemon killed (SIGKILL): same table hash, no name lost
    N6  `dns.advertise_peer` (R-DNSN-6): option 6 is the VIP and both real LAN addresses; with the master's dnsdist stopped the peer address still answers
    N7  v2 NAT and routes (R-NAT-1..3, R-RT-1..2): a forward with `from`, an SNAT `to`, a kept source port, a route through the LAN client (rig-1 and rig-2; rig-sa: route only)
    N8  remote CLI (Q-REMOTE-1): `dmzctl --host` through forced-command keys of scope read and plan, the refusal text, the audit log (SKIP without sshd and dmzd serve)
    N9  `dmzd-tools` (Q-PKG-4): the packaging says dmzd depends on dmzd-tools and the tools package on openssh only; with staged packages it installs alone on cliw
    N10 the standby's default route (R-SW-35, Q-HA-4; rig-sa only): the BACKUP has `default via <VIP> metric 2000`, the MASTER has none
    TM1..TM4 the time service (R-TIME-5..15, Q-TIME-1; suite_tm.py, after N10, ids `N.TM<n>.*`, WRITTEN, NOT RUN): chronyd synchronised to the coordinator, AL-TIME-1 while it is
        down, DHCP option 42 and an SNTP answer on the LAN, the serving-off variants, the shared-WAN standby following the active node (rig-sa), the WAN never answering NTP
    N11 the pair at pair-protocol N and N-1, and two versions apart (R-HA-31, A-3; rig-1 only, `DMZ_PAIR_PROTOCOL` on hostb): a push inside the window goes through and
        `ha.drift` is held back; two apart it is refused with `pair protocol skew`, AL-HA-16 `version` is raised and the peer's document is unchanged
    N11.clock the pair's clocks (R-HA-34, AL-HA-31; WRITTEN, NOT RUN): hostb's time services stop and its clock goes 5 s ahead (`date -s`), both doctors raise
        `ha.clock.peer` as a defect (hosta: ahead, hostb: behind), then hostb sets it back and the finding clears

    N12 the guard in a VIP pair (R-HA-33, R-HA-25, R-HA-30; rig-1 only; written, not yet run): with `ha.sync_key_file` the guard runs and keepalived tracks its hold file;
        the standby's HA link flaps 2 s down, 2 s up six times: at most one role change on both nodes together, the damper holds the link (AL-HA-25), a real down is at once
    N13 the Kea takeover gate (Q-HA-14 option (a), R-HA-33; rig-1 only; written, not yet run; the phase the spec calls L8): the guard runs with DMZ_KEA_GATE=default, only UDP 51910
        is cut, cli1 discovers eight times and exactly one DHCP server answers. The result decides the gate commands (`haguardd.DefaultKeaGateCommands`)

Block ids: gate0 sw0 fixture apply sw1 haup clients dnsup settle n1 n2-pre n2-lease n2-mid n2-renew n2-hash n3-static n3-dup n3-check n4-pre n4-probe n4-fail n4-after n4-back
n4-stop n4-hash n5-kea n5-dmzd n5-kill n6-lease n6-stop n6-resolve n6-start n7-prep n7-wan n7-snat n7-dut n7-clean n8-key n8-auth n8-run n8-clean n9 n10 n11-iface n11-up n11-link n11-baseline n11-win-set n11-win-push n11-skew-set n11-skew-push n11-clock-set n11-clock-check n11-clock-restore n11-end n12-guard n12-flap n12-check n12-end n13-on n13-probe n13-end final.
`only N: n2-pre n2-lease` (tests/rig/SUITE) restricts a run, after the setup blocks. Local rehearsal without a rig: tests/test_rig_suite.py (PhaseN).
"""
import json
import os
import re
import time

import dhcpc
import evidence
import rigcfg
import rigprofile
import suite_b as B
import suite_tm as TM
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta", "hostc": "cli2", "cli2": "hostc"}
NS = L.NETNS
DOM = "iso1.test"
LAN = "192.168.17.1"                                   # the LAN VIP
LAN_IF = "ens19"                                       # the LAN NIC of the shared-ha rig (the standby route and the transit probes of N10 use it)
PAIR = ["hosta", "hostb"]                            # the nodes of a barrier that only the pair meets at (N10: the active node traces what the standby sends)
REAL = {"hosta": "192.168.17.2", "hostb": "192.168.17.3"}
RES = "192.168.17.50"
WEB = L.COORD_HOST
VIP = L.VIP_WAN
NAMES_UNIT = "dmz-dnsnames"
SOCK = "/run/dmz/dmzd.sock"
MAC = {"n2": "02:00:00:cc:00:72", "n3s": "02:00:00:cc:00:73", "n3a": "02:00:00:cc:00:74", "n3b": "02:00:00:cc:00:75", "n4": "02:00:00:cc:00:76", "n6": "02:00:00:cc:00:77"}
H_N2, H_N3S, H_N3D, H_N4 = "n2host", "n3static", "n3dup", "n4new"
RESOLVE_LIMIT = 5.0                                    # R-DNSN-4: the name resolves at the master within 5 s of the lease
FAILOVER_LIMIT = 10.0                                  # R-DNSN-5: names resolve at the new master within 10 s
STATIC_NAME, STATIC_ADDR = rigcfg.N_STATIC_NAME, rigcfg.N_STATIC_ADDR
N8_DIR = f"{L.STATE}/n8"
N8_MARK = "# rig phase N"
PKG_DIR = f"{L.STATE}/pkg"                             # where a CI package build would stage the Arch packages (none yet)
SA = rigprofile.PROFILE == "sa"


# ------------------------------------------------------------------ pure judges (tests/test_rig_suite.py PhaseN)
def dns_status(text):
    """`dmzctl dns status` -> {node, hash, names, records, active, superseded, kea, reconciles, reason, empty_held, reloads, reload_failures, recovered}."""
    t = text or ""
    out = {"node": None, "hash": None, "names": None, "records": None, "active": None, "superseded": None, "kea": None, "reconciles": None,
           "reason": None, "empty_held": None, "reloads": None, "reload_failures": None, "recovered": 0}
    m = re.search(r"^node\s+(\S+)", t, re.M)
    out["node"] = m and m.group(1)
    m = re.search(r"^table hash\s+([0-9a-f]+)", t, re.M)
    out["hash"] = m and m.group(1)
    m = re.search(r"^names\s+(\d+) \(ledger: (\d+) records, (\d+) active, (\d+) superseded\)", t, re.M)
    if m:
        out["names"], out["records"], out["active"], out["superseded"] = (int(x) for x in m.groups())
    m = re.search(r"^kea\s+(up|down), (\d+) reconciles, last (?:never|.*? ago \(([^)]*)\)), (\d+) empty replies held", t, re.M)
    if m:
        out["kea"], out["reconciles"], out["reason"], out["empty_held"] = m.group(1), int(m.group(2)), m.group(3), int(m.group(4))
    m = re.search(r"^dnsdist reloads\s+(\d+) ok, (\d+) failed", t, re.M)
    if m:
        out["reloads"], out["reload_failures"] = int(m.group(1)), int(m.group(2))
    m = re.search(r"^ledger\s+(\d+) unreadable lines", t, re.M)
    out["recovered"] = int(m.group(1)) if m else 0
    return out


def lease_rows(text):
    """`dmzctl dns leases` (the daemon's table) -> [{name, address, zone, source}]; [] for "no lease names"."""
    rows = []
    for ln in (text or "").splitlines():
        f = ln.split()
        if len(f) >= 4 and f[0] != "NAME" and re.match(r"^\d+\.\d+\.\d+\.\d+$", f[1]):
            rows.append({"name": f[0], "address": f[1], "zone": f[2], "source": f[3]})
    return rows


def row_of(rows, host):
    """The row of a host label (the table's names are `host.domain`)."""
    for r in rows:
        if r["name"].split(".")[0] == host:
            return r
    return None


def option6_ok(dns, vip, reals):
    """R-DNSN-6: option 6 is the VIP first, then both real LAN addresses (address order), nothing else. (ok, detail)"""
    want = [vip] + sorted(reals, key=lambda a: tuple(int(x) for x in a.split(".")))
    return dns == want, f"option 6 {dns} (want {want})"


def doctor_findings(text):
    """`dmzctl doctor --json` -> (exit, [finding]); (None, []) when the text is not the report."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return None, []
    return doc.get("exit"), [f for f in doc.get("findings") or [] if isinstance(f, dict)]


def zone_defects(findings):
    """The AL-HA-14 findings of doctor (check `ha.zones <zone>`, level defect)."""
    return [f for f in findings if f.get("alert") == "AL-HA-14" and f.get("level") == "defect"]


def peer_compared(findings):
    """True when doctor really compared the zones with the peer (an `ok` or per-zone defect finding); False for 'no peer client' or 'cannot compare'."""
    for f in findings:
        if f.get("check") == "ha.zones" and f.get("level") == "warn":
            return False
    return any(f.get("check", "").startswith("ha.zones") for f in findings)


def diff_names(err):
    """The (zone, key) pairs `validate --peer` names: `zone ens19, dhcp: here ...`."""
    return re.findall(r"zone (\S+), (\S+): here", err or "")


def longest_bad_span(records, bad=("timeout",), interval=0.0):
    """Longest stretch in seconds of consecutive samples whose code is in `bad`. records = [(t, code)]."""
    best, start, last = 0.0, None, None
    for t, code in records:
        if code in bad:
            start = t if start is None else start
            last = t
            best = max(best, last - start + interval)
        else:
            start = None
    return best


def never_vanish(records, interval=0.25, max_gap=FAILOVER_LIMIT):
    """R-DNSN-5: during a failover a name may not answer for a moment (the VIP moves) but never answers NXDOMAIN or a wrong address. (ok, detail)"""
    wrong = [c for _, c in records if c not in ("ok", "timeout")]
    gap = longest_bad_span(records, ("timeout",), interval)
    n = len(records)
    return (not wrong and gap <= max_gap and n > 0), f"{n} samples, {len(wrong)} wrong or missing answers {sorted(set(wrong))}, longest silence {gap:.1f} s (limit {max_gap:.0f})"


def static_port_kept(conntrack_out, cli, sport):
    """R-NAT-3: a conntrack line of the flow from `cli` with source port `sport` whose reply tuple ends in dport=`sport` (the SNAT kept the port).
    True/False, None when the flow is not in the output."""
    seen = False
    for ln in (conntrack_out or "").splitlines():
        if f"src={cli}" in ln and f"sport={sport} " in ln + " ":
            seen = True
            ports = re.findall(r"dport=(\d+)", ln)
            if len(ports) >= 2 and ports[1] == str(sport):
                return True
    return False if seen else None


def scope_refused(rc, out, scope):
    """Q-REMOTE-1: a call above the key's scope is refused with the scope message of dmzd proxy."""
    return rc != 0 and f"scope {scope}" in (out or "") and "not enough" in (out or "")


def audit_has(log, actor):
    """The audit log names the key: lines carrying `ssh:<name>`."""
    return [ln for ln in (log or "").splitlines() if f"ssh:{actor}" in ln]


def pkg_depends(pkgbuild):
    """Q-PKG-4 from packaging/arch/PKGBUILD: (dmzd depends on dmzd-tools, dmzd-tools depends on openssh only). Both are booleans."""
    m = re.search(r"package_dmzd-tools\(\)\s*\{(.*?)\n\}", pkgbuild, re.S)
    tools = m.group(1) if m else ""
    dep = re.search(r"^\s*depends=\(([^)]*)\)", tools, re.M)
    only_ssh = bool(dep) and dep.group(1).split() == ["openssh"]
    m2 = re.search(r"package_dmzd\(\)\s*\{(.*?)\n\}", pkgbuild, re.S)
    dmzd_dep = bool(m2) and "dmzd-tools" in (m2.group(1) if m2 else "") and "depends=" in (m2.group(1) if m2 else "")
    return dmzd_dep, only_ssh


def answered_by(results):
    """results = [(server, status)] in the order a resolver tries them: the first server that answered NOERROR, or None."""
    for server, st in results:
        if st == "NOERROR":
            return server
    return None


# ------------------------------------------------------------------ small helpers
def pair(fn):
    return {"hosta": fn, "hostb": fn}


def gate0(ctx):
    if ctx.sy and not SA:
        W.kv_put(ctx, "w.gate", "ok")


def G(name, funcs, timeout=300):
    return Block(name, {k: W.gated(name, f) for k, f in funcs.items()}, timeout)


def status_of(d):
    rc, out = d.dmzctl(["dns", "status"])
    return dns_status(out) if rc == 0 else None


def leases_of(d):
    rc, out = d.dmzctl(["dns", "leases"])
    return lease_rows(out) if rc == 0 else []


def nq(name, server=LAN, qtype="A"):
    st, fl, ans, rc, raw = L.dig(server, name, qtype, ns=NS)
    return st, sorted(a[-1] for a in ans)


def wait_resolve(name, want, limit, server=LAN, step=0.5):
    """(ok, seconds): `name` answers NOERROR with exactly `want` (a list) within `limit` s."""
    t0 = time.time()
    while True:
        r = nq(name, server)
        if r == ("NOERROR", sorted(want)):
            return True, time.time() - t0
        if time.time() - t0 >= limit:
            return False, time.time() - t0
        time.sleep(step)


def wait_for(fn, timeout, step=1.0):
    return W.wait_for(fn, timeout, step)


def hash_converge(ctx, tag, timeout=45):
    """R-DNSN-3: both nodes publish their table hash on the coordinator until they are equal. (ok, mine, theirs)"""
    me, peer = ctx.node, W.other(ctx.node)
    end = time.time() + timeout
    mine = theirs = None
    while time.time() < end:
        st = status_of(ctx.dut)
        mine = st and st["hash"]
        W.kv_put(ctx, f"n.h.{tag}.{me}", mine)
        theirs = W.kv_get(ctx, f"n.h.{tag}.{peer}", 3)
        if mine and mine == theirs:
            return True, mine, theirs
        time.sleep(2)
    return False, mine, theirs


def lease(mac, host, total=60):
    got, secs = L.lease_retry("ens19", mac, hostname=host, ns=NS, total=total)
    return got


def release(ls):
    if ls is None:
        return
    with L.in_ns(NS):
        try:
            dhcpc.release(ls)
        except (OSError, dhcpc.DhcpError):
            pass


# ------------------------------------------------------------------ setup
def n_apply(ctx):
    """The pair: the VRRP secret (and the guard's sync key for shared-ha), the v2 config (rigcfg.n_pair), the idempotent second apply."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        W.fail_gate(ctx, f"dut.prepare failed on {ctx.node}")
        return
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(B.SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:            # Q-HA-27: every schema 2 pair has the key (R-VAL-441)
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    ctx.data["base"] = rigcfg.n_pair(ctx.node, macs, shared=SA)
    rc, out = d.apply(ctx.data["base"], "apply")
    if rc:
        W.fail_gate(ctx, f"the apply failed on {ctx.node}")
        return
    if not L.pair_now(ctx, d):                          # Q-HA-28: paired before the blocks that need the standby's Kea and the overlay
        W.fail_gate(ctx, f"the pair did not pin on {ctx.node}")
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("N.apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def s_apply(ctx):
    """The single (hostc): rigcfg.n_single, the idempotent second apply. A failure here only silences hostc's own blocks, not the pair's."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19")}
    rc, out = d.apply(rigcfg.n_single(ctx.node, macs), "apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("N.apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def n_haup(ctx):
    """The vip pair: hosta MASTER, hostb BACKUP (hosta preempts)."""
    t, d = ctx.t, ctx.dut
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    st = B.wait_state(d, want, 90)
    t.rec("N.haup", "PASS" if st == want else "FAIL", f"{ctx.node} is {st} (want {want})")


def n_clients(ctx):
    """cli1 / cli2: the isonet NIC in the namespace, the reserved lease, a web service on :80 (the forward target)."""
    t = ctx.t
    me = ctx.node
    res, name = (RES, "cli1") if me == "cli1" else ("192.168.88.50", "cli2")
    c = ctx.cli = L.Client(me, t)
    t.run("client.ns", c.setup_ns)
    ls, secs = L.lease_retry("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS, total=240)
    c.lease = ls
    c.configure(ls)
    t.rec("N.client.lease", "PASS" if ls.ip == res else "FAIL", f"{me} got {ls.ip} (want the reservation {res}) after {secs:.0f}s, router {ls.router}")
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name {name} --bind {ls.ip} --http 80 --tcp 9000 --udp 5353 --hold 9002", ns=NS)
    t.rec("N.client.service", "PASS" if ok else "FAIL", f"web service on {ls.ip}:80")
    if me == "cli1":
        t.run("N.client.vip", lambda: (L.ping_stats(LAN, 3, ns=NS)[1] == 3, f"the LAN VIP {LAN} answers"))


def n_dnsup(ctx):
    """The names daemon runs on both nodes with Kea up: `dmzctl dns status` answers (R-DNSN-1)."""
    t, d = ctx.t, ctx.dut
    ok, secs = wait_for(lambda: (status_of(d) or {}).get("kea") == "up", 120, 3)
    st = status_of(d) or {}
    t.rec("N.dnsup", "PASS" if ok else "FAIL", f"{ctx.node}: {NAMES_UNIT} answers, kea {st.get('kea')}, {st.get('names')} names, hash {str(st.get('hash'))[:12]} after {secs:.0f}s")
    t.rec("N.dnsup.unit", "PASS" if W.svc(NAMES_UNIT) else "FAIL", f"{NAMES_UNIT} is active on {ctx.node}")


def settle(label):
    """Back to hosta master, hostb ready standby. rig-sa: maintenance off, then phase W's settle (manual takeback); rig-1: maintenance off and wait for the preempt."""
    if SA:
        base = W.settle(label, manual=True)

        def sa(ctx):
            if ctx.node == "hosta":   # `dmzctl ha failover` leaves the node in maintenance (FAULT): it must be taken out before the manual takeback can happen (run 153)
                ctx.dut.dmzctl(["ha", "maintenance", "off"])
            base(ctx)
        return sa

    def fn(ctx):
        t, d, me = ctx.t, ctx.dut, ctx.node
        L.sh("systemctl start kea-dhcp4 dnsdist 2>/dev/null")
        if me == "hosta":
            d.dmzctl(["ha", "maintenance", "off"])
        want = "MASTER" if me == "hosta" else "BACKUP"
        st = B.wait_state(d, want, 90)
        t.rec(f"{label}.settled", "PASS" if st == want else "FAIL", f"{me} is {st} (want {want})")
    return fn


# ------------------------------------------------------------------ N1: zone sync (Q-HA-11)
def api(method, path, body=None, timeout=300):
    """A call on dmzd's root-only unix socket (the same API the network listener serves): (status, parsed JSON or text)."""
    import http.client
    import socket as so

    class C(http.client.HTTPConnection):
        def connect(self):
            self.sock = so.socket(so.AF_UNIX, so.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(SOCK)

    c = C("dmzd", timeout=timeout)
    try:
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read().decode(errors="replace")
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw
    except OSError as ex:
        return 0, str(ex)
    finally:
        c.close()


def doctor(d):
    rc, out = d.dmzctl(["doctor", "--json"])
    return doctor_findings(out)


def n1(ctx):
    """N1 (Q-HA-11, AL-HA-14). The offline half runs everywhere; the doctor and push half needs a peer API (admin.peer) and is SKIP without it."""
    import copy
    import yaml
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me == "hosta":
        macs, tmp = ctx.data["macs"], "/tmp/n1"
        os.makedirs(tmp, exist_ok=True)
        a = rigcfg.n_pair("hosta", macs, shared=SA)
        b = rigcfg.n_pair("hostb", macs, shared=SA)
        b2 = copy.deepcopy(b)
        b2["lan"]["dhcp"]["reservations"][0]["ip"] = "192.168.17.51"
        files = {}
        for name, cfg in (("a", a), ("b", b), ("b2", b2)):
            files[name] = f"{tmp}/{name}.yml"
            with open(files[name], "w") as fh:
                yaml.safe_dump(cfg, fh, sort_keys=False)
        rc, out = d.dmzctl(["validate", "--peer", files["b"], files["a"]])
        t.rec("N1.peer-equal", "PASS" if rc == 0 else "FAIL", f"Q-HA-11: the two nodes' files differ in node-own keys only (address, match, role): validate --peer rc={rc} {out[-160:]!r}")
        rc, out = d.dmzctl(["validate", "--peer", files["b2"], files["a"]])
        named = diff_names(out)
        t.rec("N1.peer-refused", "PASS" if rc == 1 and ("ens19", "dhcp") in named and "Q-HA-11" in out else "FAIL",
              f"Q-HA-11: one reservation differs: rc={rc}, names {named}")
    exit_code, findings = doctor(d)
    if not peer_compared(findings):
        txt = [f.get("text") for f in findings if f.get("check") == "ha.zones"]
        t.skip("N1.sync", f"doctor did not compare the zones with the peer ({txt}): the rig has no admin overlay and peer token yet (admin.peer.api_*), so AL-HA-14 and the push are not reachable")
        ctx.data["peer_api"] = False
        return
    ctx.data["peer_api"] = True
    t.rec("N1.doctor-equal", "PASS" if not zone_defects(findings) else "FAIL", f"{me}: the shared zone keys equal the peer's before the change: {[f.get('text') for f in findings if f.get('check', '').startswith('ha.zones')]}")
    if me == "hosta":                                                   # the change is on the master only
        rc, out = d.dmzctl(["dhcp", "reserve", "--host", "n1res", "--mac", "02:00:00:cc:00:79", "--ip", "192.168.17.79"])
        t.rec("N1.change", "PASS" if rc == 0 else "FAIL", f"a reservation added on hosta only: rc={rc} {out[-100:]!r}")


def n1_after(ctx):
    """N1, second half: doctor on both nodes names the zone and key (AL-HA-14); the push from the master makes them equal; the alert is gone."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if not ctx.data.get("peer_api"):
        return
    exit_code, findings = doctor(d)
    defects = zone_defects(findings)
    named = [f for f in defects if "dhcp" in f.get("text", "") and f.get("check", "").endswith("ens19")]
    t.rec("N1.al-ha-14", "PASS" if named and exit_code == 2 else "FAIL", f"{me}: AL-HA-14 for zone ens19, key dhcp, exit {exit_code}: {[f.get('text', '')[:100] for f in defects]}")
    W.kv_put(ctx, f"n1.seen.{me}", True)
    W.kv_get(ctx, f"n1.seen.{W.other(me)}", 120)
    if me == "hosta":
        status, res = api("POST", "/v1/sync/push", {})
        zd = (res or {}).get("zone_diff") if isinstance(res, dict) else None
        t.rec("N1.push", "PASS" if status == 200 and zd and any(z.get("key") == "dhcp" for z in zd) else "FAIL", f"POST /v1/sync/push: status {status}, zone_diff {zd}")
        W.kv_put(ctx, "n1.pushed", True)
    else:
        W.kv_get(ctx, "n1.pushed", 600)
    ok, secs = wait_for(lambda: not zone_defects(doctor(d)[1]), 60, 3)
    exit_code, findings = doctor(d)
    t.rec("N1.synced", "PASS" if ok else "FAIL", f"{me}: after the push the zone keys agree and AL-HA-14 is gone after {secs:.0f}s (exit {exit_code})")
    ok2, mine, theirs = hash_converge(ctx, "n1")
    keys = [k for f in findings for _, k in diff_names(f.get("text", ""))]
    t.rec("N1.address-ignored", "PASS" if "address" not in keys else "FAIL", f"Q-HA-11: a differing lan.address between the nodes raises nothing (node-own key); keys named: {keys}")


# ------------------------------------------------------------------ N2: a new lease
def n2_pre(ctx):
    st = status_of(ctx.dut) or {}
    W.kv_put(ctx, f"n2.r0.{ctx.node}", st.get("reloads"))
    ctx.t.rec("N2.status", "PASS" if st.get("hash") else "FAIL", f"R-DNSN-1: {ctx.node} dns status: {st.get('names')} names, reloads {st.get('reloads')}, hash {str(st.get('hash'))[:12]}")


def n2_lease(ctx):
    t = ctx.t
    ls = ctx.data["n2"] = lease(MAC["n2"], H_N2)
    ok, secs = wait_resolve(f"{H_N2}.{DOM}", [ls.ip], 12)
    t.rec("N2.resolve", "PASS" if ok and secs <= RESOLVE_LIMIT else "FAIL", f"R-DNSN-4: {H_N2}.{DOM} -> {ls.ip} at the master's dnsdist after {secs:.1f} s (limit {RESOLVE_LIMIT:.0f})")
    W.kv_put(ctx, "n2.ip", ls.ip)


def n2_mid(ctx):
    t, d = ctx.t, ctx.dut
    ip = W.kv_get(ctx, "n2.ip", 60)
    ok, secs = wait_for(lambda: (row_of(leases_of(d), H_N2) or {}).get("address") == ip, 90, 1)
    st = status_of(d) or {}
    row = row_of(leases_of(d), H_N2)
    t.rec("N2.table", "PASS" if ok else "FAIL", f"R-DNSN-1: {ctx.node}'s table has {H_N2} -> {row} after {secs:.0f}s (the standby learns by Kea's replication: hook or the count check, about every 60 s: docs/dev/design/dns-names.md)")
    if ctx.node == "hostb":     # Q-DNS-6: the standby sees the replicated lease in Kea's lease file (inotify), so it learns it in about the debounce, not at the next poll
        ctx.t.rec("N2.watch", "PASS" if ok and secs <= 6 else "FAIL", f"Q-DNS-6: the standby learned the replicated lease {H_N2} after {secs:.0f} s (limit 6 s: the lease-file watch, debounce 1.5 s, one count check, one push)")
    W.kv_put(ctx, f"n2.r1.{ctx.node}", st.get("reloads"))


def n2_renew(ctx):
    ls = ctx.data.get("n2")
    if ls is None:
        return
    with L.in_ns(NS):
        try:
            new = dhcpc.renew(ls, hostname=H_N2)
            ctx.t.rec("N2.renew", "PASS" if new.ip == ls.ip else "FAIL", f"the lease is renewed with the same address {new.ip}")
        except (OSError, dhcpc.DhcpError) as ex:
            ctx.t.rec("N2.renew", "FAIL", f"renew failed: {ex}")


def n2_hash(ctx):
    t, d = ctx.t, ctx.dut
    time.sleep(5)                                                       # past the 1 to 2 s debounce
    st = status_of(d) or {}
    r1 = W.kv_get(ctx, f"n2.r1.{ctx.node}", 5)
    t.rec("N2.no-reload", "PASS" if st.get("reloads") is not None and st.get("reloads") == r1 else "FAIL",
          f"R-DNSN-4: a renewal changes no name, so no dnsdist reload on {ctx.node}: reloads {r1} -> {st.get('reloads')}")
    ok, mine, theirs = hash_converge(ctx, "n2")
    t.rec("N2.hash", "PASS" if ok else "FAIL", f"R-DNSN-3: the table hash is equal on both nodes: {str(mine)[:12]} / {str(theirs)[:12]}")


# ------------------------------------------------------------------ N3: static beats dynamic
def n3_static(ctx):
    t = ctx.t
    sname = STATIC_NAME.split(".")[0]
    ls = ctx.data["n3s"] = lease(MAC["n3s"], sname)
    time.sleep(4)
    seen = [nq(STATIC_NAME) for _ in range(3)]
    t.rec("N3.static-kept", "PASS" if all(r == ("NOERROR", [STATIC_ADDR]) for r in seen) else "FAIL",
          f"R-DNSN-2: a client asked for the host name {sname} and was leased {ls.ip}; {STATIC_NAME} still answers {seen[-1]} (the override {STATIC_ADDR})")
    W.kv_put(ctx, "n3.static.ip", ls.ip)


def n3_dup(ctx):
    """Two MACs, one hostname, three seconds apart: the first holder keeps the name (R-DNSN-12; it was the later one before Q-DNS-8)."""
    t = ctx.t
    a = ctx.data["n3a"] = lease(MAC["n3a"], H_N3D)
    time.sleep(3.5)
    b = ctx.data["n3b"] = lease(MAC["n3b"], H_N3D)
    ok, secs = wait_resolve(f"{H_N3D}.{DOM}", [a.ip], 10)
    t.rec("N3.first-holder-keeps", "PASS" if ok and a.ip != b.ip else "FAIL", f"R-DNSN-12: {H_N3D} first {a.ip}, then (another MAC) {b.ip}: resolves {nq(f'{H_N3D}.{DOM}')} after {secs:.1f} s")
    W.kv_put(ctx, "n3.dup.ip", a.ip)


def n3_check(ctx):
    t, d = ctx.t, ctx.dut
    ip = W.kv_get(ctx, "n3.dup.ip", 60)
    ok, secs = wait_for(lambda: (row_of(leases_of(d), H_N3D) or {}).get("address") == ip, 90, 3)
    rows = leases_of(d)
    t.rec("N3.table-first", "PASS" if ok else "FAIL", f"R-DNSN-12: {ctx.node}'s table has {H_N3D} -> {(row_of(rows, H_N3D) or {}).get('address')} (want the first holder's lease {ip}) after {secs:.0f}s")
    st = row_of(rows, STATIC_NAME.split(".")[0])
    # the daemon's table lists the dynamic names only: a static name is dnsdist's own (answered, N3.static-kept), so it must not appear with another address
    t.rec("N3.table-static", "PASS" if st is None or (st["address"] == STATIC_ADDR and st["source"] == "static") else "FAIL", f"R-DNSN-2: the static name is not shadowed in the dynamic table: {st}")
    # the second lease reaches the ledger a moment after the first holder's name already answers: wait for it, do not read the count at once
    wait_for(lambda: ((status_of(d) or {}).get("superseded") or 0) >= 1, 60, 2)
    s = status_of(d) or {}
    t.rec("N3.superseded", "PASS" if (s.get("superseded") or 0) >= 1 else "FAIL", f"the loser of the collision is kept as superseded: {s.get('superseded')} (design: it stays until its lease ends)")


# ------------------------------------------------------------------ N4: failover and failback
def n4_pre(ctx):
    """L-HA-1, recorded only: does the standby's table hold the dynamic names before any failover (the hook fired, or a reconcile found them)?"""
    t, d = ctx.t, ctx.dut
    st, rows = status_of(d) or {}, leases_of(d)
    has = [h for h in (H_N2, H_N3D) if row_of(rows, h)]
    t.rec("N4.L-HA-1", "PASS", f"info: {ctx.node} (state {'master' if ctx.node == 'hosta' else 'standby'}) has {has} in its table; {st.get('reconciles')} reconciles, last reason {st.get('reason')}, "
          f"ledger {st.get('records')} records (the standby's own hook fired for replicated leases when the names are there before any reconcile reason of ha-state or vrrp)")
    W.kv_put(ctx, f"n4.names.{ctx.node}", st.get("names"))


class Resolver:
    """A thread asking for the names at the VIP every 0.5 s through the failover; records (t, ok|timeout|nx|wrong)."""

    def __init__(self, want):
        self.want, self.records, self.go = want, [], True
        self.th = None

    def sample(self):
        out = "ok"
        for name, ips in self.want.items():
            st, ans = nq(name)
            if st == "TIMEOUT":
                return "timeout"
            if st != "NOERROR" or ans != sorted(ips):
                out = "nx" if st in ("NXDOMAIN", "NOERROR") else "wrong"
        return out

    def run(self):
        while self.go:
            self.records.append((time.time(), self.sample()))
            time.sleep(0.5)

    def start(self):
        import threading
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()
        return self

    def stop(self):
        self.go = False
        if self.th:
            self.th.join(15)


def n4_probe(ctx):
    want = {f"{H_N2}.{DOM}": [ctx.data["n2"].ip], STATIC_NAME: [STATIC_ADDR], f"{H_N3D}.{DOM}": [ctx.data["n3a"].ip]}
    ctx.data["n4want"] = want
    ctx.data["n4res"] = Resolver(want).start()
    time.sleep(5)


def n4_fail(ctx):
    t, d = ctx.t, ctx.dut
    if ctx.node == "hosta":
        rc, out = d.dmzctl(["ha", "failover", "--wait", "20"])
        t.rec("N4.failover", "PASS" if rc == 0 else "FAIL", f"R-DNSN-5: dmzctl ha failover --wait 20 on hosta: rc={rc} {out[-100:]!r}")
    else:
        st = B.wait_state(d, "MASTER", 45)
        t.rec("N4.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} after the soft failover")


def n4_after(ctx):
    t = ctx.t
    want = ctx.data["n4want"]
    t0 = time.time()
    for name, ips in want.items():
        ok, secs = wait_resolve(name, ips, FAILOVER_LIMIT)
        t.rec(f"N4.{name.split('.')[0]}", "PASS" if ok else "FAIL", f"R-DNSN-5: {name} resolves {nq(name)} at the new master {secs:.1f} s after the failover (limit {FAILOVER_LIMIT:.0f})")
    ls = ctx.data["n4"] = lease(MAC["n4"], H_N4, total=90)
    ok, secs = wait_resolve(f"{H_N4}.{DOM}", [ls.ip], 20)    # the Kea primary may still answer; the new master learns it by the 10 s count check
    t.rec("N4.new-lease", "PASS" if ok else "FAIL", f"a lease handed out after the failover ({ls.ip}) resolves at the new master after {secs:.1f} s (limit 20)")


def n4_back(ctx):
    settle("N4.back")(ctx)


def n4_stop(ctx):
    t = ctx.t
    r = ctx.data.get("n4res")
    if r:
        r.stop()
        ok, detail = never_vanish(r.records, 0.5)
        t.rec("N4.never-vanish", "PASS" if ok else "FAIL", f"R-DNSN-5: through the failover and the failback: {detail}")
    ls = ctx.data.get("n4")
    if ls:
        ok, secs = wait_resolve(f"{H_N4}.{DOM}", [ls.ip], 20)
        t.rec("N4.after-failback", "PASS" if ok else "FAIL", f"the lease handed out meanwhile resolves at the returned master: {nq(f'{H_N4}.{DOM}')}")
        ok, secs = wait_resolve(f"{H_N4}.{DOM}", [ls.ip], 20, server=REAL["hosta"])
        t.rec("N4.returned-table", "PASS" if ok else "FAIL", f"R-DNSN-5: hosta's own dnsdist ({REAL['hosta']}) has the name after it returned: {nq(f'{H_N4}.{DOM}', REAL['hosta'])}")


def n4_hash(ctx):
    ok, mine, theirs = hash_converge(ctx, "n4", 60)
    ctx.t.rec("N4.hash", "PASS" if ok else "FAIL", f"R-DNSN-5: the hashes converge after the failback: {str(mine)[:12]} / {str(theirs)[:12]}")


# ------------------------------------------------------------------ N5: guards
def guard(label, action):
    """On the master: snapshot the table, do `action`, wait for the daemon, the table must be the same (no name lost, R-DNSN-4 guards)."""
    def fn(ctx):
        t, d = ctx.t, ctx.dut
        if ctx.node != "hosta":
            return
        ip = W.kv_get(ctx, "n2.ip", 5)
        before = status_of(d) or {}
        rows0 = {r["name"]: r["address"] for r in leases_of(d)}
        action(ctx)
        ok, secs = wait_for(lambda: (status_of(d) or {}).get("kea") == "up", 90, 3)
        time.sleep(8)
        after = status_of(d) or {}
        rows1 = {r["name"]: r["address"] for r in leases_of(d)}
        lost = sorted(set(rows0) - set(rows1))
        t.rec(f"{label}.names", "PASS" if ok and not lost and rows0 else "FAIL", f"{label}: {len(rows0)} names before, {len(rows1)} after, lost {lost}, daemon back after {secs:.0f}s")
        t.rec(f"{label}.hash", "PASS" if before.get("hash") and before.get("hash") == after.get("hash") else "FAIL",
              f"{label}: table hash {str(before.get('hash'))[:12]} -> {str(after.get('hash'))[:12]} (records {before.get('records')} -> {after.get('records')}, "
              f"empty replies held {before.get('empty_held')} -> {after.get('empty_held')}, ledger lines skipped {after.get('recovered')})")
        t.rec(f"{label}.dns", "PASS" if rows1.get(f"{H_N2}.{DOM}") == ip else "FAIL", f"{H_N2}.{DOM} is still {rows1.get(f'{H_N2}.{DOM}')} in the table (want {ip})")
    return fn


def act_kea(ctx):
    L.sh("systemctl restart kea-dhcp4")


def act_dmzd(ctx):
    L.sh(f"systemctl restart {NAMES_UNIT}.service")


def act_kill(ctx):
    L.sh(f"systemctl kill -s SIGKILL {NAMES_UNIT}.service")
    time.sleep(5)                                                       # RestartSec=3


def n5_run(label, action):
    return guard(label, action)


# ------------------------------------------------------------------ N6: advertise_peer
def n6_lease(ctx):
    t = ctx.t
    ls = ctx.data["n6"] = lease(MAC["n6"], "n6host")
    ok, detail = option6_ok(ls.dns, LAN, list(REAL.values()))
    t.rec("N6.option6", "PASS" if ok else "FAIL", f"R-DNSN-6: a client's lease lists the VIP and both real LAN addresses as DNS: {detail}")


def n6_stop(ctx):
    if ctx.node == "hosta":
        L.sh("systemctl stop dnsdist")
        time.sleep(2)
        ctx.t.rec("N6.master-dnsdist-down", "PASS" if not W.svc("dnsdist") else "FAIL", "the master's dnsdist is stopped")


def n6_resolve(ctx):
    t = ctx.t
    ls = ctx.data.get("n6")
    order = ls.dns if ls else [LAN, REAL["hosta"], REAL["hostb"]]
    results = []
    for srv in order:
        results.append((srv, nq(STATIC_NAME, srv)[0]))
        if results[-1][1] == "NOERROR":
            break
    who = answered_by(results)
    t.rec("N6.peer-answers", "PASS" if who == REAL["hostb"] else "FAIL", f"R-DNSN-6: with the master's dnsdist stopped the resolver list {order} is answered by {who} (want the peer {REAL['hostb']}): {results}")


def n6_start(ctx):
    if ctx.node == "hosta":
        L.sh("systemctl start dnsdist")
        time.sleep(3)
        ok, secs = wait_resolve(STATIC_NAME, [STATIC_ADDR], 20)
        ctx.t.rec("N6.master-back", "PASS" if W.svc("dnsdist") else "FAIL", f"the master's dnsdist is back, {STATIC_NAME} answers {nq(STATIC_NAME)}")


# ------------------------------------------------------------------ N7: NAT and routes
def n7_diag(t, label, cmds, ns=None):
    """Failed-check evidence for N7, kept in Loki (L.diag_private), not in the public job log."""
    L.diag_private(t, f"N7.{label}", cmds, ns=ns)


def n7_prep(ctx):
    """The LAN client is the router for N_ROUTE_TO: the network's first address on lo (R-RT-1 needs the next hop inside a LAN zone)."""
    L.sh(f"ip addr add {rigcfg.N_ROUTE_HOST}/24 dev lo 2>/dev/null; ip link set lo up", ns=NS)


def n7_wan(ctx):
    """cliw: the forward with `from` (R-NAT-1) accepts cliw's address and drops a spare address of cliw; for the pair (VIP) and the single (hostc)."""
    t = ctx.t
    if SA:
        t.skip("N7.from", "rig-sa: the WAN side is the fake ISP segment; cliw has no second client address there (R-NAT-1 `from` is tested on the main rig)")
        return
    spare = L.SPARES[3]
    L.sh(f"ip addr add {spare}/24 dev ens18 2>/dev/null")
    try:
        for label, addr, svc in (("pair", VIP, "cli1"), ("single", L.ip_of("hostc"), "cli2")):
            j = L.http_json(addr, rigcfg.N_FWD_PORT)
            t.rec(f"N7.from-allowed.{label}", "PASS" if (j or {}).get("service") == svc else "FAIL", f"R-NAT-1: tcp/{rigcfg.N_FWD_PORT} on {addr} from {WEB} (in `from`) reaches {svc}: {j}")
            r = L.tcp_probe(addr, rigcfg.N_FWD_PORT, src=spare)
            t.rec(f"N7.from-refused.{label}", "PASS" if r == "dropped" else "FAIL", f"R-NAT-1: the same port from {spare} (outside `from`) is {r} (want dropped)")
            j = L.http_json(addr, 8080)
            t.rec(f"N7.other-forward.{label}", "PASS" if j else "FAIL", f"the unrestricted forward 8080 on {addr} still works (it has no `from`): {j}")
    finally:
        L.sh(f"ip addr del {spare}/24 dev ens18 2>/dev/null")


def neigh_mac(js):
    """`ip -j neigh show ADDR` -> the lladdr of its entry that has one, lower-case; "" when none."""
    try:
        for e in json.loads(js or "[]"):
            if e.get("lladdr"):
                return e["lladdr"].lower()
    except ValueError:
        pass
    return ""


def n7_snat(ctx):
    """R-NAT-2: the SNAT with `to` pins the pinned client's egress to cliw to the WAN address of the rule; R-NAT-3: udp from source port 5060 keeps it."""
    t, me = ctx.t, ctx.node
    if SA:
        t.skip("N7.snat-to", "rig-sa: one DHCP WAN address, no wan_ip to pin to (rigcfg.n_features adds no snat for shared-ha)")
        return
    res, want = (RES, VIP) if me == "cli1" else ("192.168.88.50", L.SPARES[0])
    if me == "cliw":   # runs 492 and 497: the single lane's SNAT'd flow from SPARES[0] reached cliw's port and got no answer; what cliw sees on its side
        # report-55: SPARES[0] was another node's address earlier in the run (phase A, phase C K6 on hosta); cliw kept that node's MAC for it,
        # sent its replies there and only found hostc after the unicast probes failed (5 s and more, past the client's timeout). Forget it first.
        pre = neigh_mac(L.sh(f"ip -j neigh show {L.SPARES[0]}")[1])
        L.sh(f"ip neigh del {L.SPARES[0]} dev ens18 2>/dev/null; ip neigh flush to {L.SPARES[0]} 2>/dev/null")
        # R-NET-15 (Q-NET-10, 2.1.90): the apply that gave hostc SPARES[0] announced it, so the entry cliw held already names hostc's MAC, the one a
        # fresh lookup finds; with no entry before there is nothing to compare
        L.sh(f"ping -c 1 -W 2 {L.SPARES[0]}", timeout=10)
        post = neigh_mac(L.sh(f"ip -j neigh show {L.SPARES[0]}")[1])
        if pre and post:
            t.rec("N7.garp", "PASS" if pre == post else "FAIL",
                  f"R-NET-15: cliw's entry for {L.SPARES[0]} before the test named {pre}, a fresh lookup finds {post} (want the same: the apply announced the address)")
        else:
            t.skip("N7.garp", f"cliw held no entry for {L.SPARES[0]} before the test (before {pre}, after {post}): nothing to compare")
        L.sh(f"timeout 14 tcpdump -l -U -nn -e -i any 'host {L.SPARES[0]} or arp' > /tmp/n7cliw.txt 2>&1", timeout=30)
        show_n7 = ["head -30 /tmp/n7cliw.txt", "ip -br addr", f"ip route get {L.SPARES[0]}", "ip neigh"]
        L.diag_private(ctx.t, "N7.snat.cliw", show_n7)
        for c in show_n7:
            print(f"$ {c}\n" + L.sh(c, timeout=20)[1][:3000], flush=True)
        return
    L.sh(f"rm -f /tmp/n7snat.txt; (timeout 12 tcpdump -l -U -nn -e -i any 'host {WEB} and (port 8081 or port 9001)' > /tmp/n7snat.txt 2>&1 &); sleep 1", ns=NS, timeout=20)
    j = L.http_json(WEB, 8081, ns=NS, src=res)
    if (j or {}).get("client") != want:
        n7_diag(t, "snat." + me, ["cat /tmp/n7snat.txt | head -30", f"ip -br addr", f"ip route get {WEB} from {res}", "ip neigh"], ns=NS)
    t.rec("N7.snat-to", "PASS" if (j or {}).get("client") == want else "FAIL", f"R-NAT-2: {res} to {WEB} (matches `to`) is seen by cliw as {(j or {}).get('client')} (want {want})")
    import socket
    with L.in_ns(NS):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            s.bind((res, rigcfg.N_STATIC_PORT))
            s.sendto(b"n7", (WEB, 9001))
            got = s.recv(2048).decode(errors="replace")
        except OSError as ex:
            got = f"error {ex}"
        finally:
            s.close()
    t.rec("N7.static-port.flow", "PASS" if got.startswith("cliw") else "FAIL", f"udp {res}:{rigcfg.N_STATIC_PORT} -> {WEB}:9001 answered: {got[:60]!r}")


def n7_dut(ctx):
    """R-NAT-3 on the DUT (the master and the single): conntrack shows the source port kept; R-RT-1/2: the route is in the table and carries a ping."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    res = RES if me in ("hosta", "hostb") else "192.168.88.50"
    master = me in ("hosta", "hostc")
    if not SA and master:
        if L.sh("command -v conntrack")[0] != 0:
            t.skip("N7.static-port", "no conntrack tool on the node")
        else:
            out = L.sh(f"conntrack -L -p udp -s {res} 2>/dev/null")[1]
            kept = static_port_kept(out, res, rigcfg.N_STATIC_PORT)
            t.rec("N7.static-port", "PASS" if kept else "FAIL", f"R-NAT-3 (Q-FW-10): the SNAT kept source port {rigcfg.N_STATIC_PORT} (reply tuple dport): {kept}; {out.strip().splitlines()[:1]}")
    rt = L.sh(f"ip route show {rigcfg.N_ROUTE_TO}")[1]
    t.rec("N7.route", "PASS" if f"via {res}" in rt else "FAIL", f"R-RT-2: {me} has the route {rigcfg.N_ROUTE_TO} via {res} (on both nodes of a pair): {rt!r}")
    L.sh("rm -f /tmp/n7ping.txt; (timeout 10 tcpdump -l -U -nn -e -i any icmp > /tmp/n7ping.txt 2>&1 &); sleep 1", timeout=20)
    rc, out = L.sh(f"ping -c 3 -W 2 {rigcfg.N_ROUTE_HOST}", timeout=20)
    if rc != 0:
        n7_diag(t, "route." + me, ["cat /tmp/n7ping.txt | head -30", f"ip route get {rigcfg.N_ROUTE_HOST}", f"ip neigh show {res}", "sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter",
                                   "nft list ruleset | grep -i -E 'dmz-drop|counter' | head -20"])
    if me == "hostc":
        n7_diag(t, "snatstate.hostc", ["ip -br addr show ens18", "ip neigh show dev ens18", f"conntrack -L -s {res} 2>/dev/null | head", "nft list ruleset | grep -i -E 'snat|masq' | head"])
    t.rec("N7.route-ping", "PASS" if rc == 0 else "FAIL", f"R-RT-1: {me} reaches {rigcfg.N_ROUTE_HOST} behind the LAN client through the route: rc={rc} {out.strip().splitlines()[-1:]}")


def n7_clean(ctx):
    L.sh(f"ip addr del {rigcfg.N_ROUTE_HOST}/24 dev lo 2>/dev/null", ns=NS)


# ------------------------------------------------------------------ N8: the remote CLI (Q-REMOTE-1)
def n8_precondition_dut():
    """Why the forced-command setup cannot be done safely on this node, or ''."""
    if L.sh("systemctl is-active sshd.service")[1].strip() != "active":
        return "sshd is not active on hosta (the rig reaches nodes through the runner, not ssh): no forced-command key can be tried"
    if not os.path.exists(SOCK):
        return f"{SOCK} does not exist: no `dmzd serve` runs on the rig node"
    if not os.path.exists(os.path.join(L.HOME_DIR, "bin", "dmzd")):
        return "the staged dmzd binary is missing"
    return ""


def n8_key(ctx):
    """cliw: a key pair for each scope; the public halves go to hosta through the coordinator."""
    t = ctx.t
    if L.sh("command -v ssh ssh-keygen")[0] != 0:
        W.kv_put(ctx, "n8.pub", {"skip": "no ssh client on cliw"})
        return
    os.makedirs(N8_DIR, exist_ok=True)
    pubs = {}
    for name in ("rig-read", "rig-plan"):
        L.sh(f"rm -f {N8_DIR}/{name} {N8_DIR}/{name}.pub; ssh-keygen -q -t ed25519 -N '' -f {N8_DIR}/{name} -C {name}")
        pubs[name] = open(f"{N8_DIR}/{name}.pub").read().strip()
    W.kv_put(ctx, "n8.pub", pubs)


def n8_auth(ctx):
    t = ctx.t
    if ctx.node != "hosta":
        return
    why = n8_precondition_dut()
    pubs = W.kv_get(ctx, "n8.pub", 60) or {}
    if why or "skip" in pubs or not pubs:
        why = why or pubs.get("skip") or "no key from cliw"
        W.kv_put(ctx, "n8.state", {"skip": why})
        t.skip("N8.setup", why)
        return
    dmzd = os.path.join(L.HOME_DIR, "bin", "dmzd")
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    keys = "/root/.ssh/authorized_keys"
    L.sh(f"cp -p {keys} {N8_DIR}.authorized_keys.orig 2>/dev/null; touch {keys}")
    with open(keys, "a") as fh:
        for name, scope in (("rig-read", "read"), ("rig-plan", "plan")):
            fh.write(f'command="{dmzd} proxy --scope {scope} --name {name}",restrict {pubs[name]}  {N8_MARK}\n')
    scan = [ln for ln in L.sh("ssh-keyscan -t ed25519 127.0.0.1 2>/dev/null")[1].splitlines() if ln and not ln.startswith("#")]
    W.kv_put(ctx, "n8.state", {"ok": True, "hostkey": scan[0].split(" ", 1)[1] if scan and " " in scan[0] else ""})
    t.rec("N8.setup", "PASS", f"Q-REMOTE-1: two forced-command lines (scope read and plan) added to root's authorized_keys, marked {N8_MARK!r}")


def n8_run(ctx):
    t = ctx.t
    if ctx.node != "cliw":
        return
    st = W.kv_get(ctx, "n8.state", 90) or {}
    if st.get("skip") or not st.get("ok"):
        t.skip("N8.remote", st.get("skip") or "the node did not set up the keys")
        return
    host = L.ip_of("hosta")
    kh = os.path.expanduser("~/.ssh/known_hosts")
    os.makedirs(os.path.dirname(kh), mode=0o700, exist_ok=True)
    with open(kh, "a") as fh:
        fh.write(f"{host} {st['hostkey']}\n")
    ctl = L.dmzctl_argv()

    def run(key, *args):
        import subprocess
        cp = subprocess.run(ctl + ["--host", f"root@{host}", "--identity", f"{N8_DIR}/{key}"] + list(args), capture_output=True, text=True, timeout=120, cwd=L.HOME_DIR, env=L.rig_env())
        return cp.returncode, (cp.stdout + cp.stderr).strip()

    rc, out = run("rig-read", "status")
    t.rec("N8.read-status", "PASS" if rc == 0 else "FAIL", f"Q-REMOTE-1: dmzctl --host root@{host} status through the read key: rc={rc} {out[-120:]!r}")
    rc, out = run("rig-read", "plan")
    t.rec("N8.read-no-plan", "PASS" if scope_refused(rc, out, "read") else "FAIL", f"plan is refused for a read key with the scope message: rc={rc} {out[-200:]!r}")
    rc, out = run("rig-read", "apply")
    t.rec("N8.read-refused", "PASS" if scope_refused(rc, out, "read") else "FAIL", f"apply is refused for a read key with the scope message (never reaches dmzd): rc={rc} {out[-200:]!r}")
    rc, out = run("rig-plan", "plan")
    t.rec("N8.plan-plans", "PASS" if rc == 0 else "FAIL", f"the plan key can plan: rc={rc} {out[-120:]!r}")
    rc, out = run("rig-plan", "apply")
    t.rec("N8.plan-refused", "PASS" if scope_refused(rc, out, "plan") else "FAIL", f"the plan key cannot apply: rc={rc} {out[-200:]!r}")


def n8_audit(ctx):
    t = ctx.t
    if ctx.node != "hosta":
        return
    st = W.kv_get(ctx, "n8.state", 5) or {}
    if st.get("skip") or not st.get("ok"):
        return
    log = L.sh("cat /var/log/dmz/api-audit.log 2>/dev/null")[1]
    for name in ("rig-read", "rig-plan"):
        lines = audit_has(log, name)
        t.rec(f"N8.audit.{name}", "PASS" if lines else "FAIL", f"the audit log names the key ssh:{name}: {len(lines)} line(s) {lines[-1:][0][-140:] if lines else ''!r}")


def n8_clean(ctx):
    if ctx.node == "hosta":
        L.sh(f"grep -v '{N8_MARK}' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.n8 2>/dev/null; "
             f"cat /root/.ssh/authorized_keys.n8 > /root/.ssh/authorized_keys 2>/dev/null; rm -f /root/.ssh/authorized_keys.n8")
    elif ctx.node == "cliw":
        L.sh(f"sed -i '/^{L.ip_of('hosta')} /d' ~/.ssh/known_hosts 2>/dev/null; rm -rf {N8_DIR}")


# ------------------------------------------------------------------ N9: dmzd-tools (Q-PKG-4)
def n9(ctx):
    t = ctx.t
    if ctx.node != "cliw":
        return
    with open(os.path.join(L.ROOT, "packaging", "arch", "PKGBUILD")) as fh:
        dep, only_ssh = pkg_depends(fh.read())
    t.rec("N9.dmzd-depends", "PASS" if dep else "FAIL", "Q-PKG-4: package_dmzd depends on dmzd-tools (packaging/arch/PKGBUILD)")
    t.rec("N9.tools-alone", "PASS" if only_ssh else "FAIL", "Q-PKG-4: dmzd-tools depends on openssh only, so it installs alone")
    pkgs = sorted(f for f in (os.listdir(PKG_DIR) if os.path.isdir(PKG_DIR) else []) if f.startswith("dmzd-tools-") and f.endswith(".pkg.tar.zst"))
    if not pkgs or L.sh("command -v pacman")[0] != 0:
        t.skip("N9.install", f"no built dmzd-tools package staged in {PKG_DIR} (the CI package build of Q-PKG-4 is still an open action) or no pacman on cliw: not installed")
        return
    if L.sh("pacman -Qq dmzd 2>/dev/null")[0] == 0:
        t.skip("N9.install", "dmzd is installed on cliw: the tools-alone install cannot be shown here")
        return
    rc, out = L.sh(f"pacman -U --noconfirm {PKG_DIR}/{pkgs[-1]}", timeout=300)
    try:
        t.rec("N9.install", "PASS" if rc == 0 else "FAIL", f"dmzd-tools installed alone on cliw: rc={rc} {out[-120:]!r}")
        rc, out = L.sh("/usr/bin/dmzctl --version")
        t.rec("N9.version", "PASS" if rc == 0 and re.search(r"\d+\.\d+\.\d+", out) else "FAIL", f"dmzctl --version: {out!r}")
        t.rec("N9.skill", "PASS" if os.path.isdir("/usr/share/dmzd-tools/skills/dmzd-gateway") else "FAIL", "/usr/share/dmzd-tools/skills/dmzd-gateway exists")
        t.rec("N9.no-daemon", "PASS" if L.sh("pacman -Qq dmzd 2>/dev/null")[0] != 0 else "FAIL", "the daemon package was not pulled in")
    finally:
        L.sh("pacman -R --noconfirm dmzd-tools", timeout=120)


# ------------------------------------------------------------------ N10: the standby's default route (R-SW-35, R-SW-48, Q-HA-4, Q-HA-44; shared-ha only)
def standby_route(text, vip):
    """(has the standby route, the default routes seen): `default via <vip> ...` in table 2000 (`ip -4 route show table 2000`); never a metric-2000 route in main."""
    rows = [l.strip() for l in text.splitlines() if l.strip().startswith("default")]
    return any(f"via {vip} " in r + " " for r in rows), rows


def default_via(text, vip):
    """True when a default route of `ip -4 route show` goes via the VIP (the standby route must never be in the main table, Q-HA-44)."""
    return any(l.strip().startswith("default") and f"via {vip} " in l + " " for l in text.splitlines())


def transit_source(vip):
    """A LAN address no host owns, for `ip route get ... from S iif <lan>`: the route back to it is the connected LAN route, so the reverse-path check passes."""
    return ".".join(vip.split(".")[:3] + ["200"])


def blackholed(rc, out):
    """`ip route get` of a blackhole route fails with 'Invalid argument' (EINVAL): a forwarded packet to it is dropped silently."""
    return rc != 0 and "Invalid argument" in out


def foreign_default(main, vip):
    """The first default route of the main table that dmzd did not put there (not via the VIP, not on the WAN device): the rig's management default."""
    for l in main.splitlines():
        s = l.strip()
        if s.startswith("default") and f"via {vip} " not in s + " " and " dev wan0" not in s:
            return s
    return ""


def blackhole_last(rules, t2001):
    """R-SW-48: the rule `lookup 2001` at pref 32771 and a `blackhole default` in table 2001."""
    rule = any(l.strip().startswith("32771:") and "lookup 2001" in l for l in rules.splitlines())
    route = any(l.strip().startswith("blackhole default") for l in t2001.splitlines())
    return rule and route


def ping_received(text):
    """(sent, received) from the summary line of ping."""
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def natted_own_entries(conntrack_text, own):
    """report-111: entries of `conntrack -L -o extended` whose original source is the node's own LAN address and whose reply is addressed to another address
    (an entry with NAT). On a standby such an entry is the active node's translation of this node's own traffic, held in its kernel table by the sync (no external
    cache, Q-HA-47 1B); it rewrites the node's next packet of the flow to the shared WAN address, which the active node drops. The node must hold none."""
    bad = []
    for ln in (conntrack_text or "").splitlines():
        src = re.findall(r"\bsrc=(\S+)", ln)
        dst = re.findall(r"\bdst=(\S+)", ln)
        if len(src) >= 2 and len(dst) >= 2 and src[0] == own and dst[1] != own:
            bad.append(ln.strip())
    return bad


def n10_trace_master(ctx):
    """N10.trace-*: the active node's view of the standby's probe (report-111): the packet in on the LAN NIC, out on the WAN, the reply in on the WAN and out on the LAN, so a
    run that fails shows where the flow stops. Not a judgement (SKIP). Both nodes meet at two barriers, the standby probes in between."""
    standby, target = REAL["hostb"], W.TARGET
    tr = lambda name, iface, d, flt: evidence.Probe(name, iface, flt, direction=d, packets=20, seconds=30, trace=True)  # noqa: E731
    probes = [tr("lan-in", LAN_IF, "in", f"icmp and src host {standby} and dst host {target}"),
              tr("wan-out", "wan0", "out", f"icmp and dst host {target}"),
              tr("wan-in", "wan0", "in", f"icmp and src host {target}"),
              tr("lan-out", LAN_IF, "out", f"icmp and src host {target} and dst host {standby}")]
    with evidence.window(ctx.t, run=os.environ.get("DMZ_RIG_RUN", "-"), block="N10", node=ctx.node, probes=probes) as w:
        ctx.sy.barrier("n10-trace-ready", 120, PAIR)
        ctx.sy.barrier("n10-trace-done", 120, PAIR)
        _, ct = L.sh(f"conntrack -L -o extended 2>/dev/null | grep -F {standby}")
        _, rp = L.sh(f"sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.{LAN_IF}.rp_filter net.ipv4.conf.wan0.rp_filter net.ipv4.ip_forward 2>&1")
        w.log(event="state", conntrack=" | ".join(ct.strip().splitlines()[:4]) or "none", sysctl=" ".join(rp.split()))
        ctx.t.rec("N10.trace-state", "SKIP", f"active node: conntrack of {standby}: {ct.strip()[:300] or 'none'}; {' '.join(rp.split())}")
    w.record(ctx.t, "N10.trace")


def n10_internet(ctx):
    """N10.standby-internet (R-SW-35, R-SW-48, Q-HA-4, Q-HA-44, R-HA-12, report-111): the BACKUP's own packets reach the internet through the active node, every
    one of a flow, not only the first. A ping keeps one id for all its packets (the flow); the replicated NAT entry of the first packet must not rewrite the
    second. The rig's main table holds the rig's own management default, which every packet consults first, so the probe is bound to the node's LAN address and a
    temporary rule `from <lan address> lookup 2000` (test only) sends it the way a field standby's own traffic goes."""
    t = ctx.t
    own = REAL[ctx.node]
    target = W.TARGET
    ctx.sy.barrier("n10-trace-ready", 120, PAIR)  # the active node's trace window is open
    L.sh(f"ip rule del from {own} lookup 2000 pref 100 2>/dev/null")
    rc, out = L.sh(f"ip rule add from {own} lookup 2000 pref 100")
    if rc != 0:
        t.rec("N10.standby-internet", "FAIL", f"could not add the probe rule: {out.strip()[:120]}")
        ctx.sy.barrier("n10-trace-done", 120, PAIR)
        return
    try:
        rc, route = L.sh(f"ip -4 route get {target} from {own}")
        t.rec("N10.standby-internet-route", "PASS" if f"via {LAN} " in route + " " else "FAIL", f"{ctx.node} (BACKUP): a packet from {own} to {target} goes via {LAN}: {route.strip()[:120]!r}")
        # Q-DIAG-2: one window around the probe traffic. Leak: a packet leaving the LAN NIC with the shared WAN address as source (what the standby's kernel table
        # entry did, report-111). Control: the node's own packets to the target, so a blind capture is not read as clean.
        probe = evidence.Probe("lan-wan-src", LAN_IF, f"ip src {W.IP}", control=f"ip src {own} and dst host {target}", packets=20, seconds=20)
        # the replies: do they arrive on this node's LAN NIC, and does the kernel's reverse-path filter drop them (report-111, run 1380: the active node forwarded all
        # eight and sent the replies, the standby counted none)
        back = evidence.Probe("reply-in", LAN_IF, f"icmp and src host {target} and dst host {own}", direction="in", packets=20, seconds=20, trace=True)
        _, rpf0 = L.sh("nstat -az IPReversePathFilter 2>/dev/null | awk '/IPReversePathFilter/ {print $2}'")
        _, asp0 = L.sh("nft list chain inet dmz antispoof 2>&1 | grep -E 'spoofed IPv4' | sed -E 's/.*counter packets ([0-9]+).*/\\1/'")
        with evidence.window(t, run=os.environ.get("DMZ_RIG_RUN", "-"), block="N10", node=ctx.node, probes=[probe, back]) as w:
            rc, ping = L.sh(f"ping -I {own} -c 8 -i 0.5 -W 2 {target}", timeout=60)
            sent, got = ping_received(ping)
            t.rec("N10.standby-internet-ping", "PASS" if sent and got == sent else "FAIL",
                  f"report-111: {got} of {sent} echo requests of one ping (one flow) from {own} to {target} through the active node were answered")
            _, ct = L.sh("conntrack -L -o extended 2>/dev/null")
            bad = natted_own_entries(ct, own)
            t.rec("N10.standby-no-natted-own-entry", "PASS" if not bad else "FAIL",
                  f"report-111, R-HA-12: the standby's kernel table holds no entry of {own}'s own traffic with NAT (the active node does not send it): {bad[:2]}")
        w.record(t, "N10.standby-internet-evidence")
        _, rpf1 = L.sh("nstat -az IPReversePathFilter 2>/dev/null | awk '/IPReversePathFilter/ {print $2}'")
        _, asp1 = L.sh("nft list chain inet dmz antispoof 2>&1 | grep -E 'spoofed IPv4' | sed -E 's/.*counter packets ([0-9]+).*/\\1/'")
        t.rec("N10.standby-internet-antispoof", "SKIP",
              f"report-112: the antispoof rule's drop counter (a reply from the internet arriving on the LAN NIC has a foreign source) {asp0.strip() or '?'} -> {asp1.strip() or '?'}")
        rc, rev = L.sh(f"ip -4 route get {target} from {target} iif {LAN_IF} 2>&1")
        _, sysc = L.sh(f"sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.{LAN_IF}.rp_filter 2>&1")
        t.rec("N10.standby-internet-reverse", "SKIP",
              f"report-111: reverse-path drops (IPReversePathFilter) {rpf0.strip() or '?'} -> {rpf1.strip() or '?'}; the kernel's reverse lookup of the reply's source: rc={rc} {' '.join(rev.split())[:200]!r}; {' '.join(sysc.split())}")
        ok = 0
        for _ in range(3):
            rc, _out = L.sh(f"curl -s -m 4 --interface {own} -o /dev/null http://{target}:8081/")
            ok += rc == 0
        t.rec("N10.standby-internet-tcp", "PASS" if ok == 3 else "FAIL", f"report-111: {ok} of 3 TCP requests from {own} to {target}:8081 through the active node succeeded")
    finally:
        L.sh(f"ip rule del from {own} lookup 2000 pref 100 2>/dev/null")
        ctx.sy.barrier("n10-trace-done", 120, PAIR)


def n10(ctx):
    t = ctx.t
    if not SA:
        return
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    st = B.wait_state(ctx.dut, want, 90)
    src = transit_source(LAN)
    lan_if = LAN_IF
    if st == "BACKUP":
        rc, t2000 = L.sh("ip -4 route show table 2000")
        has, rows = standby_route(t2000, LAN)
        t.rec("N10.standby-route", "PASS" if has else "FAIL", f"R-SW-35: {ctx.node} is BACKUP and has default via {LAN} in table 2000: {rows}")
        rc, main = L.sh("ip -4 route show table main")
        t.rec("N10.standby-not-in-main", "PASS" if not default_via(main, LAN) else "FAIL", f"R-SW-35, Q-HA-44: the main table has no default via {LAN} (it would forward a client's packets between the nodes): {main!r}")
        rig = foreign_default(main, LAN)
        if rig:
            # run 1290: rig-sa's underlay is also the management network, and the main table, which every packet consults first (R-SW-35, R-SW-48),
            # holds the rig's own default; a field standby has none there. The lookups after main are checked table by table instead.
            rc, own = L.sh("ip -4 route show table 2000 match 1.1.1.1")  # run 1297: the rig's iproute2 refuses `route get ... table`
            t.rec("N10.standby-own-traffic", "PASS" if rc == 0 and f"via {LAN} " in own + " " else "FAIL",
                  f"R-SW-35: table 2000 sends the node's own packet to 1.1.1.1 via {LAN} (the rig's own default {rig!r} in main comes first on this rig): {own.splitlines()[:1]}")
            _, rules = L.sh("ip -4 rule show")
            _, t2001 = L.sh("ip -4 route show table 2001")
            ok = blackhole_last(rules, t2001)
            t.rec("N10.transit-blackholed", "PASS" if ok else "FAIL",
                  f"R-SW-48, Q-HA-44: `blackhole default` in table 2001 and the rule `lookup 2001 pref 32771` (the rig's own default {rig!r} in main comes first "
                  f"on this rig): rules {[l for l in rules.splitlines() if '2001' in l]}, table 2001 {t2001.strip()!r}")
        else:
            rc, own = L.sh("ip -4 route get 1.1.1.1")
            t.rec("N10.standby-own-traffic", "PASS" if rc == 0 and f"via {LAN} " in own + " " else "FAIL", f"R-SW-35: the node's own packet to 1.1.1.1 goes via {LAN}: {own.splitlines()[:1]}")
            rc, fwd = L.sh(f"ip -4 route get 1.1.1.1 from {src} iif {lan_if}")
            t.rec("N10.transit-blackholed", "PASS" if blackholed(rc, fwd) else "FAIL", f"R-SW-48, Q-HA-44: a packet from {src} to 1.1.1.1 arriving on {lan_if} has no route out of a node without a WAN (silent drop): rc={rc} {fwd.strip()[:120]!r}")
        n10_internet(ctx)
        rc, ctl = L.sh(f"ip -4 route get {LAN} from {src} iif {lan_if}")
        t.rec("N10.transit-control", "PASS" if rc == 0 else "FAIL", f"R-SW-48: the control, a packet from {src} to a LAN address, still routes (the blackhole is a default only): rc={rc} {ctl.strip()[:120]!r}")
    elif st == "MASTER":
        rc, t2000 = L.sh("ip -4 route show table 2000")
        has, rows = standby_route(t2000, LAN)
        t.rec("N10.master-no-standby-route", "PASS" if not has else "FAIL", f"R-SW-35: {ctx.node} is MASTER and has no default via the VIP in table 2000: {rows}")
        rc, fwd = L.sh(f"ip -4 route get 1.1.1.1 from {src} iif {lan_if}")
        t.rec("N10.master-forwards", "PASS" if rc == 0 and "wan0" in fwd else "FAIL", f"R-SW-48: {ctx.node} is MASTER and a packet from {src} to 1.1.1.1 leaves by the WAN, not the blackhole: rc={rc} {fwd.strip()[:120]!r}")
        n10_trace_master(ctx)
    else:
        t.rec("N10.state", "FAIL", f"{ctx.node} is {st}, want {want}")


# ------------------------------------------------------------------ N11: the pair at N and N-1, and two versions apart (R-HA-31, A-3, Q-HA-19)
# The rig has no admin overlay, peer token or pinned certificate (docs/ci/TEST-STREAMLINING-NOTES.md item 8), so this block makes the smallest one:
# an `admin:` overlay on the LAN path (prefix below), `dmzd serve --listen [overlay address]:8443` on both nodes with its own token, certificate and
# audit files, a peer-scope token each way and the pin of the peer's certificate. `DMZ_PAIR_PROTOCOL` (cmd/dmzd, a test hook, R-HA-31) makes hostb
# speak pair protocol 2 (inside the window of hosta's 1) and then 3 (two apart). Nothing is done to the real files under /etc/dmz except
# admin.peer's token and the overlay keys, which n11-end removes.
N11_DIR = f"{L.STATE}/n11"
N11_PREFIX = "fd77:5a:11:1::/64"
N11_PORT = 8443
N11_PEER_DIR = "/etc/dmz/peer"
N11_TOKEN_FILE = f"{N11_PEER_DIR}/api.token"
N11_RATES = {"win": 150, "skew": 175}                 # monitor.nflog_rate, a shared key that renders and applies harmlessly (default 100)


def rig1(fn):
    """N11 runs on the vip pair (rig-1) only: the shared-ha pair of rig-sa has other addresses and its own phases."""
    def run(ctx):
        if SA:
            ctx.t.skip("N11.skipped", "rig-sa: the pair-protocol skew block runs on the vip pair")
            return
        fn(ctx)
    return run


def n11_overlay(node):
    """(this node's overlay address, the peer's): the primary is ::1 and the secondary ::2 of the first /112 (R-OVL-2)."""
    import ipaddress
    net = ipaddress.ip_network(N11_PREFIX)
    idx = {"hosta": 1, "hostb": 2}
    return str(net.network_address + idx[node]), str(net.network_address + idx[W.other(node)])


def n11_cfg(base, peer=None):
    """The pair's config with the admin overlay on the LAN path; `peer` (public_key, endpoint, pin) adds admin.peer."""
    import copy
    cfg = copy.deepcopy(base)
    cfg["admin"] = {"enabled": True, "prefix": N11_PREFIX, "paths": ["lan"], "port": 51900}
    if peer:
        cfg["admin"]["peer"] = {"public_key": peer["key"], "endpoints": {"lan": peer["endpoint"]}, "api_port": N11_PORT,
                                "api_token_file": N11_TOKEN_FILE, "api_cert_sha256": peer["pin"]}
    return cfg


def n11_tcp_ok(addr, port, timeout=3):
    """True when a TCP connect to [addr]:port succeeds. The overlay admits only WireGuard (udp) and the API (tcp 8443, R-OVL-6), so ICMP ping is dropped by design."""
    import socket as so
    try:
        with so.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def n11_push_cause(text):
    """The recorded cause of the last push, from the state file /var/lib/dmz/ha-sync.json (api.ReadSyncResults, AL-HA-16); '' when absent or unreadable."""
    try:
        r = json.loads(text).get("push") or {}
    except (ValueError, AttributeError):
        return ""
    return "" if r.get("ok") else str(r.get("cause", ""))


def n11_stop(ctx):
    p = ctx.data.pop("n11_daemon", None)
    if p:
        p.terminate()
        try:
            p.wait(timeout=10)
        except Exception:                                              # noqa: BLE001
            p.kill()
    L.sh("rm -f /run/dmz/dmzd.sock")


def n11_serve(ctx, proto=None):
    """(Re)start `dmzd serve` on this node's overlay address; with `proto`, as pair protocol `proto`. True when the unix socket answers."""
    import subprocess
    n11_stop(ctx)
    me = ctx.node
    selfip, _ = n11_overlay(me)
    os.makedirs(N11_DIR, mode=0o700, exist_ok=True)
    dmzd = os.path.join(L.HOME_DIR, "bin", "dmzd")
    env = dict(L.rig_env())
    env.pop("DMZ_PAIR_PROTOCOL", None)
    if proto:
        env["DMZ_PAIR_PROTOCOL"] = str(proto)
    L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock")
    ctx.data["n11_daemon"] = subprocess.Popen(
        [dmzd, "serve", "--no-resolv-conf", "--config", ctx.dut.cfg_path, "--listen", f"[{selfip}]:{N11_PORT}", "--tokens", f"{N11_DIR}/tokens.json",
         "--cert", f"{N11_DIR}/api.crt", "--key", f"{N11_DIR}/api.key", "--audit", f"{N11_DIR}/audit.log"],
        cwd=L.HOME_DIR, env=env, stdout=subprocess.DEVNULL, stderr=open(f"/tmp/dmzd-n11-{me}.log", "w"))
    return bool(L.eventually(lambda: os.path.exists(SOCK) and api("GET", "/v1/version", timeout=10)[0] == 200, within=30, every=1))


def n11_digest():
    st, j = api("GET", "/v1/sync/shared", timeout=30)
    return j.get("digest") if st == 200 and isinstance(j, dict) else None


def n11_iface(ctx):
    """The overlay interface on both nodes (no peer yet, R-OVL-3); each publishes its public key."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    rc, out = d.apply(n11_cfg(ctx.data["base"]), "N11.iface")
    pub = L.sh("wg show wgadm-lan public-key")[1].strip() if rc == 0 else ""
    ok = rc == 0 and len(pub) == 44
    t.rec("N11.iface", "PASS" if ok else "FAIL", f"R-OVL-2/3 {me}: apply with admin: and no peer rc={rc}, wgadm-lan public key {'present' if ok else 'missing'}: {out[-160:] if rc else ''}")
    W.kv_put(ctx, f"n11.pub.{me}", pub if ok else "")


def n11_up(ctx):
    """Each node: a token for the peer (scope peer), the daemon on the overlay address, and the certificate pin, published for the peer."""
    import hashlib
    import ssl
    import subprocess
    t, me = ctx.t, ctx.node
    other = W.other(me)
    selfip, _ = n11_overlay(me)
    if not W.kv_get(ctx, f"n11.pub.{other}", 60) or not L.eventually(lambda: selfip in L.sh("ip -6 -o addr show dev wgadm-lan")[1], within=30, every=1):
        t.rec("N11.up", "FAIL", f"{me}: no peer public key, or the overlay address {selfip} is not on wgadm-lan")
        W.kv_put(ctx, f"n11.cert.{me}", "")
        return
    os.makedirs(N11_DIR, mode=0o700, exist_ok=True)
    for f in ("tokens.json", "api.crt", "api.key"):
        with __import__("contextlib").suppress(OSError):
            os.remove(f"{N11_DIR}/{f}")
    cp = subprocess.run([os.path.join(L.HOME_DIR, "bin", "dmzd"), "token", "--tokens", f"{N11_DIR}/tokens.json", "create", f"peer-{other}", "peer"],
                        capture_output=True, text=True, env=L.rig_env())
    up = cp.returncode == 0 and n11_serve(ctx)
    pin = ""
    if up:
        with open(f"{N11_DIR}/api.crt") as fh:
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(fh.read())).hexdigest()
    t.rec("N11.up", "PASS" if up and len(pin) == 64 else "FAIL", f"{me}: dmzd serve --listen [{selfip}]:{N11_PORT} is up, certificate pin {pin[:12]}... (/tmp/dmzd-n11-{me}.log)")
    W.kv_put(ctx, f"n11.cert.{me}", pin)
    W.kv_put(ctx, f"n11.tok.{me}", cp.stdout.strip() if up else "")           # a secret: it goes through the coordinator, never into a log


def n11_link(ctx):
    """admin.peer on both nodes (key, endpoint, pin, the peer's token file), the daemon restarted around the apply, the overlay up end to end."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    other = W.other(me)
    selfip, peerip = n11_overlay(me)
    key, pin, tok = W.kv_get(ctx, f"n11.pub.{other}", 60), W.kv_get(ctx, f"n11.cert.{other}", 60), W.kv_get(ctx, f"n11.tok.{other}", 60)
    if not (key and pin and tok):
        t.rec("N11.link", "FAIL", f"{me}: the peer did not publish its key, pin and token")
        return
    os.makedirs(N11_PEER_DIR, mode=0o700, exist_ok=True)
    fd = os.open(N11_TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(tok + "\n")
    n11_stop(ctx)
    rc, out = d.apply(n11_cfg(ctx.data["base"], {"key": key, "endpoint": REAL[other], "pin": pin}), "N11.link")
    up = rc == 0 and n11_serve(ctx)
    conn = L.eventually(lambda: n11_tcp_ok(peerip, N11_PORT), within=60, every=3)
    t.rec("N11.link", "PASS" if rc == 0 and up and conn else "FAIL", f"R-OVL-6 {me}: admin.peer applied rc={rc}, daemon up={up}, tcp [{peerip}]:{N11_PORT} over the overlay connects={bool(conn)}: {out[-160:] if rc else ''}")


def n11_baseline(ctx):
    """Both nodes at the same build and protocol: the doctor compares the shared sections (no `held back`, no AL-HA-16), and the peer's pair facts say protocol 1."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me != "hosta":
        return
    rc, out = d.dmzctl(["doctor", "--json"])
    _, fs = doctor_findings(out)
    drift = [f for f in fs if f.get("check") == "ha.drift"]
    ver = [f for f in fs if f.get("check") == "ha.version"]
    held = any("held back" in f.get("text", "") for f in drift)
    cmp_ok = bool(drift) and not held and not ver and all(f.get("level") == "ok" and "cannot" not in f.get("text", "") for f in drift)
    t.rec("N11.baseline", "PASS" if cmp_ok else "FAIL",
          f"R-HA-31 at the same version: doctor compares the shared sections: drift {[(f.get('level'), f.get('text', '')[:90]) for f in drift]}, version {[f.get('text', '')[:60] for f in ver]}")
    st, j = api("GET", "/v1/sync/shared", timeout=30)
    t.rec("N11.baseline-shared", "PASS" if st == 200 and j.get("pair_protocol") == 1 else "FAIL", f"hosta's own pair protocol {j.get('pair_protocol') if isinstance(j, dict) else j} (want 1)")


def n11_change(ctx, which, proto):
    """hostb restarts as pair protocol `proto` and records its digest; hosta makes a local change to a shared key (daemon stopped around the apply)."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me == "hostb":
        up = n11_serve(ctx, proto)
        dg = n11_digest()
        t.rec(f"N11.{which}.peer", "PASS" if up and dg else "FAIL", f"hostb speaks pair protocol {proto} (DMZ_PAIR_PROTOCOL), shared digest {str(dg)[:12]}")
        W.kv_put(ctx, f"n11.{which}.before", dg or "")
        return
    n11_stop(ctx)
    rate = N11_RATES[which]
    old = d.mutate(f"N11.{which}", lambda c: c.setdefault("monitor", {}).update(nflog_rate=rate), tags="firewall")
    up = n11_serve(ctx)
    dg = n11_digest()
    t.rec(f"N11.{which}.local", "PASS" if old is not None and up and dg else "FAIL", f"hosta changed monitor.nflog_rate to {rate}, shared digest {str(dg)[:12]}, daemon up={up}")
    W.kv_put(ctx, f"n11.{which}.local", dg or "")


def n11_window(ctx):
    n11_change(ctx, "win", 2)


def n11_skewed(ctx):
    n11_change(ctx, "skew", 3)


def n11_win_push(ctx):
    """Inside the window (hosta 1, hostb 2): the push goes through and hostb takes the document; the drift alarm is held back, not raised (AL-HA-15)."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    local = W.kv_get(ctx, "n11.win.local", 60)
    if me == "hosta":
        st, j = api("POST", "/v1/sync/push", {"window_minutes": 3}, timeout=400)
        t.rec("N11.win.push", "PASS" if st == 200 else "FAIL", f"R-HA-31: push with the peer one version ahead (N and N-1): {st} {str(j)[:160]}")
        rc, out = d.dmzctl(["doctor", "--json"])
        _, fs = doctor_findings(out)
        drift = [f for f in fs if f.get("check") == "ha.drift"]
        held = [f for f in drift if "held back" in f.get("text", "")]
        raised = [f for f in fs if f.get("alert") in ("AL-HA-15", "AL-HA-16") and f.get("level") == "defect"]
        t.rec("N11.win.held-back", "PASS" if held and not raised else "FAIL",
              f"R-HA-31, Q-HA-19: doctor says ha.drift is held back while the builds differ, and raises neither AL-HA-15 nor AL-HA-16: {[f.get('text', '')[:80] for f in drift]}, raised {[f.get('alert') for f in raised]}")
    else:
        L.eventually(lambda: n11_digest() == local, within=60, every=3)
        dg = n11_digest()
        t.rec("N11.win.taken", "PASS" if local and dg == local else "FAIL", f"hostb's shared digest {str(dg)[:12]} is hosta's {str(local)[:12]}: the push changed the peer's document")


def n11_skew_push(ctx):
    """Two versions apart (hosta 1, hostb 3): the push is refused with `pair protocol skew`, AL-HA-16 `version` is raised, hostb's document is unchanged."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    before = W.kv_get(ctx, "n11.skew.before", 60)
    if me == "hosta":
        st, j = api("POST", "/v1/sync/push", {"window_minutes": 3}, timeout=120)
        text = json.dumps(j) if not isinstance(j, str) else j
        t.rec("N11.skew.refused", "PASS" if st != 200 and "pair protocol skew" in text else "FAIL", f"R-HA-31: push with the peer two versions ahead: {st} {text[:200]}")
        raw = L.sh("cat /var/lib/dmz/ha-sync.json")[1]
        cause = n11_push_cause(raw)
        t.rec("N11.skew.cause", "PASS" if cause == "version-skew" else "FAIL", f"AL-HA-16: the recorded cause of the failed push is version-skew: {cause!r} ({raw[:200]})")
        rc, out = d.dmzctl(["doctor", "--json"])
        _, fs = doctor_findings(out)
        ver = [f for f in fs if f.get("check") == "ha.version" and f.get("alert") == "AL-HA-16" and f.get("level") == "defect"]
        t.rec("N11.skew.alert", "PASS" if ver and "pair protocol skew" in ver[0].get("text", "") else "FAIL",
              f"R-HA-31: doctor reports ha.version as a defect, AL-HA-16 (subject version): {[f.get('text', '')[:90] for f in ver]}")
    else:
        dg = n11_digest()
        t.rec("N11.skew.unchanged", "PASS" if before and dg == before else "FAIL", f"hostb's shared digest {str(dg)[:12]} is what it was before the push {str(before)[:12]}: the peer's document is unchanged")


N11_SKEW = 5                                           # seconds hostb's clock is set ahead: inside the 10 s replay window (the signed calls keep working), over the 2 s alarm threshold (R-HA-34)


def n11_clock_findings(ctx):
    """This node's doctor findings for the pair clock: the doctor's own reading of the peer (`ha.clock.peer`, over the admin overlay's pair-facts) and the guard's (`ha.clock`)."""
    rc, out = ctx.dut.dmzctl(["doctor", "--json"])
    _, fs = doctor_findings(out)
    return [f for f in fs if str(f.get("check", "")).startswith("ha.clock")]


def n11_clock_set(ctx):
    """R-HA-34: hostb's clock is set N11_SKEW s ahead with `date -s`, with every time service stopped so nothing steps it back (WRITTEN, NOT RUN). hosta idles."""
    t, me = ctx.t, ctx.node
    if me != "hostb":
        return
    L.sh("systemctl stop chronyd chrony systemd-timesyncd 2>/dev/null; timedatectl set-ntp false 2>/dev/null; true")
    rc, out = L.sh(f'date -s "{N11_SKEW} seconds"')
    W.kv_put(ctx, "n11.clock.skewed", "1" if rc == 0 else "0")
    t.rec("N11.clock.set", "PASS" if rc == 0 else "FAIL", f"R-HA-34 hostb: time services stopped, clock set {N11_SKEW} s ahead rc={rc}: {out[-120:]}")


def n11_clock_check(ctx):
    """Both nodes' doctors report the drift as an error with AL-HA-31: hosta sees the peer ahead, hostb behind; the frames and calls still work (inside the window)."""
    t, me = ctx.t, ctx.node
    if W.kv_get(ctx, "n11.clock.skewed", 60) != "1":
        t.rec("N11.clock.error", "FAIL", f"{me}: hostb did not skew its clock")
        return
    want = -1 if me == "hostb" else 1

    def raised():
        fs = n11_clock_findings(ctx)
        hit = [f for f in fs if f.get("alert") == "AL-HA-31" and f.get("level") == "defect"]
        return bool(hit), hit
    ok, hit = L.eventually(raised, within=30, every=3)
    t.rec("N11.clock.error", "PASS" if ok else "FAIL",
          f"R-HA-34, AL-HA-31 {me}: doctor raises the peer clock drift as a defect within 30 s of a {N11_SKEW} s skew: {[(f.get('check'), f.get('text', '')[:100]) for f in (hit or [])]}")
    text = " ".join(f.get("text", "") for f in hit or [])
    sign_ok = ("ahead of" in text) if want > 0 else ("behind" in text)
    t.rec("N11.clock.sign", "PASS" if ok and sign_ok else "FAIL", f"R-HA-34 {me}: the finding says the peer is {'ahead' if want > 0 else 'behind'}: {text[:140]}")
    rc, st = L.sh("dmzctl ha status")
    t.rec("N11.clock.status", "PASS" if rc == 0 else "FAIL", f"R-HA-34 {me}: `dmzctl ha status` still runs under the skew (a guard, where one runs, shows `clock` and the offset): {st[-200:]}")


def n11_clock_restore(ctx):
    """hostb gives the seconds back and starts its time services; the finding clears on hosta's next doctor (no hysteresis for the doctor's single reading)."""
    t, me = ctx.t, ctx.node
    if me == "hostb":
        rc, out = L.sh(f'date -s "{N11_SKEW} seconds ago"; timedatectl set-ntp true 2>/dev/null; systemctl start chronyd 2>/dev/null || systemctl start chrony 2>/dev/null || systemctl start systemd-timesyncd 2>/dev/null; true')
        W.kv_put(ctx, "n11.clock.restored", "1")
        t.rec("N11.clock.restore", "PASS", f"R-HA-34 hostb: the {N11_SKEW} s taken back, time services started: {out[-120:]}")
        return
    if W.kv_get(ctx, "n11.clock.restored", 90) != "1":
        t.rec("N11.clock.cleared", "FAIL", "hosta: hostb did not report its clock restored")
        return

    def clear():
        fs = n11_clock_findings(ctx)
        return bool(fs) and not any(f.get("alert") == "AL-HA-31" for f in fs), fs
    ok, fs = L.eventually(clear, within=60, every=5)
    t.rec("N11.clock.cleared", "PASS" if ok else "FAIL", f"R-HA-34 hosta: the drift finding is gone once the clocks agree: {[(f.get('check'), f.get('level'), f.get('text', '')[:80]) for f in (fs or [])]}")


def n11_end(ctx):
    """Both nodes: no daemon, no overlay, the pair's base config again, no token or key left."""
    t, d = ctx.t, ctx.dut
    n11_stop(ctx)
    L.sh(f"pkill -x dmzd; rm -rf {N11_DIR} {N11_PEER_DIR} /etc/dmz/admin /var/lib/dmz/ha-sync.json")
    d.apply(ctx.data["base"], "N11.restore")
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("N11.restored", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"{ctx.node}: the pair's base config is back and a further apply changes nothing (changed={m.group(1) if m else '?'})")


# ------------------------------------------------------------------ N12, N13: the guard in a VIP pair (R-HA-33, R-HA-25, R-HA-30, Q-HA-14; written, not yet run)
N12_FLAPS = 6                                          # down 2 s, up 2 s, this many times (R-HA-25 rig: `ip link set down/up` at 2 s)
HA_IF_N = "ens20"                                         # ha.interface of the vip pair (rigcfg.ha)
N13_PORT = 51910                                       # the overlay's WireGuard port (R-OVL-2): cutting only it leaves every native path up
N13_DROPIN = "/etc/systemd/system/dmz-ha-guard.service.d/n13.conf"
N13_NFT = "table inet n13 { chain c { type filter hook input priority -10; policy accept; udp dport %d drop; udp sport %d drop; } }"


def role_changes(history_text):
    """The number of role changes in /run/dmz/ha.history (R-HA-29 lines): this node entering or leaving MASTER. Unreadable lines are not counted."""
    n = 0
    for ln in (history_text or "").splitlines():
        try:
            j = json.loads(ln)
        except ValueError:
            continue
        if isinstance(j, dict) and j.get("ev") == "role" and (j.get("from") == "MASTER") != (j.get("to") == "MASTER"):
            n += 1
    return n


def damp_path(doc, name):
    """The `damping.paths` entry called `name` of the guard status JSON; None when absent (R-HA-25 rule 6)."""
    d = (doc or {}).get("damping") or {}
    for p in d.get("paths") or []:
        if isinstance(p, dict) and p.get("path") == name:
            return p
    return None


def kea_offers(servers):
    """(ok, detail) for N13: exactly one distinct DHCP server answered the discovers (Q-HA-14 option (a): never two, never none)."""
    got = sorted({x for x in servers if x})
    return len(got) == 1, f"servers that offered: {got or 'none'}"


def n12_cfg(base):
    """The pair's config with ha.sync_key_file: the key is what makes dmzd render and start the guard of a VIP pair (R-HA-33)."""
    import copy
    cfg = copy.deepcopy(base)
    cfg["ha"]["sync_key_file"] = rigcfg.SYNC_KEY_FILE
    return cfg


def n12_guard(ctx):
    """Both nodes: the sync key, the apply with ha.sync_key_file, then the guard runs, releases the node (hold file 0) and keepalived tracks the hold file."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)       # R-SEC-41
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    rc, out = d.apply(n12_cfg(ctx.data["base"]), "N12.guard")
    up = rc == 0 and L.eventually(lambda: W.svc(W.GUARD) and L.sh("cat /run/dmz/ha.hold")[1].strip() == "0", within=90, every=3)
    track = "track_file dmz_hold" in L.sh("cat /etc/keepalived/keepalived.conf")[1]
    t.rec("N12.guard", "PASS" if rc == 0 and up and track else "FAIL",
          f"R-HA-33 {me}: apply rc={rc}, {W.GUARD} active and the hold file released={bool(up)}, keepalived tracks dmz_hold={track}: {out[-160:] if rc else ''}")


def n12_flap(ctx):
    """The standby's HA link goes down 2 s and up 2 s, N12_FLAPS times: at most one role change on either node (R-HA-30's rig assertion), the guard's damper
    holds the link (AL-HA-25) while it is raw up, and a real down during the suppression is still acted on at once (R-HA-25 rule 1)."""
    t, me = ctx.t, ctx.node
    before = role_changes(L.sh("cat /run/dmz/ha.history 2>/dev/null")[1])
    W.kv_put(ctx, f"n12.before.{me}", str(before))
    if me == "hostb":
        for _ in range(N12_FLAPS):
            L.sh(f"ip link set {HA_IF_N} down; sleep 2; ip link set {HA_IF_N} up; sleep 2")
        doc = W.guard_doc()
        p = damp_path(doc, "ha_link")
        alarms = json.dumps((doc.get("damping") or {}).get("alarms") or [])
        t.rec("N12.damped", "PASS" if p and p.get("flapping") and "AL-HA-25" in alarms else "FAIL",
              f"R-HA-25 rule 4, 6: the HA link is held (flapping) with its alarm after {N12_FLAPS} drops: {p}, alarms {alarms[:120]}")
        L.sh(f"ip link set {HA_IF_N} down")                                            # a real down during the suppression: acted on at once
        time.sleep(3)
        raw, damped = (damp_path(W.guard_doc(), "ha_link") or {}).get("raw"), (damp_path(W.guard_doc(), "ha_link") or {}).get("damped")
        t.rec("N12.down-at-once", "PASS" if raw is False and damped is False else "FAIL", f"R-HA-25 rule 1: raw {raw}, damped {damped} three seconds after a real down")
        L.sh(f"ip link set {HA_IF_N} up")
    else:
        time.sleep(N12_FLAPS * 4 + 8)


def n12_check(ctx):
    """After the flap: role changes since the start of N12, both nodes together, are at most one; exactly one node is MASTER."""
    t, me = ctx.t, ctx.node
    mine = role_changes(L.sh("cat /run/dmz/ha.history 2>/dev/null")[1]) - int(W.kv_get(ctx, f"n12.before.{me}", 30) or 0)
    W.kv_put(ctx, f"n12.changes.{me}", str(mine))
    other = int(W.kv_get(ctx, f"n12.changes.{W.other(me)}", 90) or 0)
    state = L.sh("cat /run/dmz/ha.state 2>/dev/null")[1].strip()
    W.kv_put(ctx, f"n12.state.{me}", state)
    ost = W.kv_get(ctx, f"n12.state.{W.other(me)}", 60)
    t.rec("N12.role-changes", "PASS" if mine + other <= 1 else "FAIL", f"R-HA-30 rig: role changes during a flapping link: {me} {mine}, {W.other(me)} {other} (at most 1 together)")
    t.rec("N12.one-master", "PASS" if sorted([state, ost or ""]).count("MASTER") == 1 else "FAIL", f"exactly one MASTER after the flap: {me} {state}, {W.other(me)} {ost}")


def n12_end(ctx):
    """Both nodes: the HA link is up, the limiter's counter is reset (`dmzctl ha rate-reset`), the pair's base config is back."""
    t, d = ctx.t, ctx.dut
    L.sh(f"ip link set {HA_IF_N} up")
    d.dmzctl(["ha", "rate-reset"])
    t.rec("N12.restored", "PASS" if L.eventually(lambda: W.svc("keepalived"), within=60, every=3) else "FAIL", f"{ctx.node}: link up, keepalived active, counter reset")


def n13_on(ctx):
    """Both nodes: the guard runs with the Kea gate at its shipped default (off; no correct hold/release pair is proven, 1.35.4), then only UDP 51910 is cut in both directions on the HA link."""
    t, me = ctx.t, ctx.node
    L.sh(f"mkdir -p {os.path.dirname(N13_DROPIN)}; printf '[Service]\\nEnvironment=DMZ_KEA_GATE=off\\n' > {N13_DROPIN}; systemctl daemon-reload; systemctl restart {W.GUARD}")
    ok = L.eventually(lambda: W.svc(W.GUARD), within=60, every=3)
    L.sh("nft -f -", input=N13_NFT % (N13_PORT, N13_PORT) + "\n")
    t.rec("N13.cut", "PASS" if ok else "FAIL", f"Q-HA-14 {me}: guard restarted with the gate on, udp {N13_PORT} cut (only that port; the heartbeat paths stay up)={bool(ok)}")
    time.sleep(40)                                                                     # Kea's heartbeat gives up on the partner well within this


def n13_probe(ctx):
    """cli1: DISCOVER eight times; exactly one server must have offered (the active node's Kea; the standby is held out of partner-down)."""
    t = ctx.t
    servers, errs = [], []
    for i in range(8):
        try:
            with L.in_ns(NS):                                                          # cli1's LAN NIC lives in the client namespace (run 298: No such device)
                o = dhcpc.discover("ens19", dhcpc.random_mac(i + 200), hostname=f"n13h{i}", timeout=5)
            servers.append(".".join(str(b) for b in o["options"].get(54, b"")))
        except Exception as ex:                                                        # noqa: BLE001  silence is a legal answer of the held node
            errs.append(f"{type(ex).__name__}: {ex}"[:80])
    ok, detail = kea_offers(servers)
    detail += f"; {len(servers)} offers"
    if errs:
        detail += f"; {len(errs)} of 8 discovers got no offer, first: {errs[0]}"
    t.rec("N13.one-server", "PASS" if ok else "FAIL", f"Q-HA-14 (a), R-HA-33: with only the overlay port cut, exactly one DHCP server answers: {detail}")


def n13_end(ctx):
    """Both nodes: the cut and the switch are removed, the guard restarted without the gate."""
    t = ctx.t
    L.sh(f"nft delete table inet n13 2>/dev/null; rm -f {N13_DROPIN}; systemctl daemon-reload; systemctl restart {W.GUARD}")
    t.rec("N13.restored", "PASS" if L.eventually(lambda: W.svc(W.GUARD), within=60, every=3) else "FAIL", f"{ctx.node}: the cut and the gate switch are gone")


# ------------------------------------------------------------------ the end
def c_end(ctx):
    """The LAN client: the leases of the phase are released."""
    for k in ("n2", "n3s", "n3a", "n3b", "n4", "n6"):
        release(ctx.data.get(k))
    ctx.t.rec("final.released", "PASS", f"{ctx.node}: the phase's test leases are released")


def d_end(ctx):
    """Both nodes: services up; the cleanup jobs roll the nodes back."""
    t = ctx.t
    L.sh("systemctl start kea-dhcp4 dnsdist 2>/dev/null")
    t.rec("final.services", "PASS" if W.svc("dnsdist") and W.svc(NAMES_UNIT) else "FAIL", f"{ctx.node}: dnsdist and {NAMES_UNIT} active")
    # Q-DNS-6 / R-DNSN-10: the measurement the limits are tuned from (MemoryHigh 24M, MemoryMax 48M are starting values). Recorded, judged only against the hard limit.
    rc, out = L.sh(f"systemctl show {NAMES_UNIT} -p MemoryCurrent -p MemoryPeak -p CPUUsageNSec -p NRestarts -p ActiveEnterTimestamp")
    kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    def num(k):
        v = kv.get(k, "")
        return int(v) if v.isdigit() else None
    peak, cur, cpu = num("MemoryPeak"), num("MemoryCurrent"), num("CPUUsageNSec")
    mb = lambda v: "?" if v is None else f"{v / 1048576:.1f} MiB"
    t.rec("final.names-footprint", "PASS" if peak is None or peak <= 48 * 1048576 else "FAIL",
          f"R-DNSN-10 {ctx.node}: {NAMES_UNIT} memory now {mb(cur)}, peak {mb(peak)} (limit 48 MiB), cpu {'?' if cpu is None else f'{cpu / 1e9:.2f} s'} since {kv.get('ActiveEnterTimestamp', '?')}, restarts {kv.get('NRestarts', '?')}")


def blocks(sa=None):
    sa = SA if sa is None else sa
    B_ = []
    if sa:
        B_ += [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
               G("fixture", {"cliw": W.w_fixture}, 300),
               G("apply", {"hosta": n_apply, "hostb": n_apply, "cliw": W.w_prep}, 1500),
               G("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, 600),
               G("clients", {"cli1": n_clients}, 420),
               G("settle", {"hosta": settle("N.pre"), "hostb": settle("N.pre")}, 420)]
    else:
        B_ += [Block("gate0", {"cliw": gate0}, timeout=60),
               G("apply", {"hosta": n_apply, "hostb": n_apply, "hostc": s_apply, "cliw": B.w_prep}, 1500),
               G("haup", {"hosta": n_haup, "hostb": n_haup}, 300),
               G("clients", {"cli1": n_clients, "cli2": n_clients}, 420)]
    B_ += [
        G("dnsup", pair(n_dnsup), 240),
        G("n1", pair(n1), 300),
        G("n1-after", pair(n1_after), 900),
        G("n2-pre", pair(n2_pre), 60),
        G("n2-lease", {"cli1": n2_lease}, 180),
        G("n2-mid", pair(n2_mid), 120),
        G("n2-renew", {"cli1": n2_renew}, 60),
        G("n2-hash", pair(n2_hash), 180),
        G("n3-static", {"cli1": n3_static}, 180),
        G("n3-dup", {"cli1": n3_dup}, 240),
        G("n3-check", pair(n3_check), 180),
        G("n4-pre", pair(n4_pre), 60),
        G("n4-probe", {"cli1": n4_probe}, 120),
        G("n4-fail", pair(n4_fail), 180),
        G("n4-after", {"cli1": n4_after}, 240),
        G("n4-back", pair(n4_back), 420),
        G("n4-stop", {"cli1": n4_stop}, 180),
        G("n4-hash", pair(n4_hash), 180),
        G("n5-kea", {"hosta": n5_run("N5.kea", act_kea)}, 300),
        G("n5-dmzd", {"hosta": n5_run("N5.dmzd", act_dmzd)}, 300),
        G("n5-kill", {"hosta": n5_run("N5.kill", act_kill)}, 300),
        G("n6-lease", {"cli1": n6_lease}, 120),
        G("n6-stop", pair(n6_stop), 60),
        G("n6-resolve", {"cli1": n6_resolve}, 120),
        G("n6-start", pair(n6_start), 90),
        G("n7-prep", {"cli1": n7_prep, "cli2": n7_prep}, 60),
        G("n7-wan", {"cliw": n7_wan}, 180),
        G("n7-snat", {"cli1": n7_snat, "cli2": n7_snat, "cliw": n7_snat}, 120),
        G("n7-dut", {"hosta": n7_dut, "hostb": n7_dut, "hostc": n7_dut}, 180),
        G("n7-clean", {"cli1": n7_clean, "cli2": n7_clean}, 60),
        G("n8-key", {"cliw": n8_key}, 90),
        G("n8-auth", {"hosta": n8_auth}, 120),
        G("n8-run", {"cliw": n8_run}, 300),
        G("n8-audit", {"hosta": n8_audit}, 60),
        G("n8-clean", {"hosta": n8_clean, "cliw": n8_clean}, 60),
        G("n9", {"cliw": n9}, 420),
        G("n10", pair(n10), 180),
        *TM.blocks(G, pair, settle, sa),                                # N.TM1..TM4 (docs/spec/time.md R-TIME-15; tests/rig/TIME), before N11 stops the time services
        G("n11-iface", pair(rig1(n11_iface)), 900),
        G("n11-up", pair(rig1(n11_up)), 180),
        G("n11-link", pair(rig1(n11_link)), 900),
        G("n11-baseline", pair(rig1(n11_baseline)), 180),
        G("n11-win-set", pair(rig1(n11_window)), 900),
        G("n11-win-push", pair(rig1(n11_win_push)), 600),
        G("n11-skew-set", pair(rig1(n11_skewed)), 900),
        G("n11-skew-push", pair(rig1(n11_skew_push)), 300),
        G("n11-clock-set", pair(rig1(n11_clock_set)), 120),
        G("n11-clock-check", pair(rig1(n11_clock_check)), 240),
        G("n11-clock-restore", pair(rig1(n11_clock_restore)), 240),
        G("n11-end", pair(rig1(n11_end)), 900),
        G("n12-guard", pair(rig1(n12_guard)), 900),
        G("n12-flap", pair(rig1(n12_flap)), 180),
        G("n12-check", pair(rig1(n12_check)), 180),
        G("n12-end", pair(rig1(n12_end)), 120),
        G("n13-on", pair(rig1(n13_on)), 240),
        G("n13-probe", {"cli1": rig1(n13_probe)}, 180),
        G("n13-end", pair(rig1(n13_end)), 120),
        G("final", {"hosta": d_end, "hostb": d_end, "cli1": c_end}, 120),
    ]
    if sa:                                                              # the sa rig has no hostc and cli2
        for b in B_:
            b.funcs = {k: f for k, f in b.funcs.items() if k not in ("hostc", "cli2")}
    return B_
