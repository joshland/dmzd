#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase MW: multi-WAN on one node (R-MWAN-9, Q-RT-3; docs/spec/multiwan.md; the rig twin of the local bed's V30). rig-sa-suite.yml only.

sa-a (logical hosta) is a single firewall with two WANs: the WAN on ens18 (static, the segment's gateway 10.77.9.1; it is also the runner's path, so it is
made silent, never cut) and the uplink on ens21, on an isolated bridge to rig-sa-isp2 (logical isp2), whose fake ISP (ispfix.py --profile isp2) leases
100.64.78.10 to sa-a's ens21 MAC only and masquerades it out of its own default route. sa-cli (cli1) is the LAN client (its reserved lease, 192.168.17.50).
sa-isp (cliw) coordinates and does nothing else. Each member is checked against its gateway only, so dropping a member's own probes makes it silent.

Which member a connection left by is read as V30 reads it: the reply destination of the box's conntrack entry is the member's address after the
masquerade (10.77.9.160 the WAN, 100.64.78.10 the uplink). The LAN client connects to the CI server's http port; the box to TCP 53 of the first DNS
server (both off-link, reached through either member); the entries are matched by source or port so the runner's own connections are never touched.

    MW1  both members up, the WAN carries new connections; the mark and fallback rules and the uplink's DHCP default route in table 201 (R-MWAN-3)
    MW2  a LAN client's and the box's own new connections leave by the WAN
    MW3  the uplink's carrier goes (`ip link set ens21 down` on sa-a): it is down within its down_after, the WAN still carries; back up after up_after
    MW4  the WAN goes silent (its probes dropped): the uplink carries new connections within the WAN's down_after; the journal line; AL-MWAN-1 and -3
    MW5  while the WAN is silent: the LAN client's and the box's new connections leave by the uplink (the box's masqueraded, R-MWAN-5); the CI server
         is still reachable from sa-a (the runner's path moved to the uplink too)
    MW6  a ruleset load (`nft -f /etc/dmz/nftables.nft`) is followed by the selector's own pick again (R-MWAN-7)
    MW7  the WAN answers again: it carries new connections after its up_after (30 s) and not before; a LAN connection leaves by it
    MWR  the rule model (Q-FW-21 phase 1, R-FW-55, R-FW-57; the bed's V32 on a real box): a block rule in on the LAN for the client's http to the
         CI server, applied through the role; the client is blocked, the box itself is not, `dmzctl fw rules ens19 --json` counts the hits; the
         rule removed, the client's http answers again

Block ids: fixture apply status connect connect-lan traffic carrier silent connect2 connect2-lan silent-traffic reload failback connect3 connect3-lan final rule rule-lan rule-hits rule-off rule-off-lan. Local rehearsal: tests/test_rig_suite.py (PhaseMW).
"""
import json
import re
import time

import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "cli1": "hosta"}
SA = True
NS = L.NETNS
WAN, UP = "ens18", rigcfg.MW_UPLINK
FIX = f"{L.STATE}/bin/ispfix.py"
ISP2_NIC = "ens19"
LAN_GW = "192.168.17.1"
RES = "192.168.17.50"
LEASE = "100.64.78.10"
LAN_DST = "10.77.0.156"                      # the CI server (http, port 80): off-link from sa-a, reached through either member
BOX_DST = L.NET["client_net"]["dns"][0]       # TCP 53 of the first DNS server: the box's own resolver uses UDP, so the entry is the test's
DROP_TABLE = "rigmw"
DAEMON_LOG = "/tmp/dmzd-mw.log"               # the rig nodes run no dmzd service: the suite starts `dmzd serve` itself, its log here
SOCK = "/run/dmz/dmzd.sock"


# ================================================================== pure helpers (unit tested in tests/test_rig_suite.py)
def member_of(conntrack_line, wan_ip, lease=LEASE):
    """The member a connection left by, from one `conntrack -L` line: the reply's destination is the member's own address after the masquerade."""
    m = re.findall(r"dst=(\S+)", conntrack_line or "")
    return {wan_ip: WAN, lease: UP}.get(m[1] if len(m) > 1 else "", "none: " + (conntrack_line or "").strip()[:200])


def active(doc):
    """The members that carry new connections, and every member's state, from GET /v1/uplinks."""
    ups = (doc or {}).get("uplinks") or []
    return [u["name"] for u in ups if u.get("active")], {u.get("name"): u.get("state") for u in ups}


def firing(doc):
    return [(a.get("id"), a.get("subject")) for a in (doc or {}).get("alerts", []) if a.get("state", "firing") == "firing"]


# ================================================================== the box
def api(path):
    rc, out = L.sh(f"curl -s -m 5 --unix-socket /run/dmz/dmzd.sock http://dmzd{path}")
    try:
        return json.loads(out)
    except ValueError:
        return None


def wait_active(want, secs):
    """Poll until exactly `want` carries new connections; -> (got, states, seconds)."""
    t0, got, st = time.time(), [], {}
    while time.time() - t0 < secs:
        got, st = active(api("/v1/uplinks"))
        if got == want:
            break
        time.sleep(0.5)
    return got, st, time.time() - t0


def box_by():
    L.sh(f"conntrack -D -p tcp -d {BOX_DST} --dport 53 >/dev/null 2>&1")
    L.sh(f"timeout 6 bash -c '</dev/tcp/{BOX_DST}/53' 2>/dev/null")
    out = L.sh(f"conntrack -L -p tcp -d {BOX_DST} --dport 53 2>/dev/null | head -1")[1]
    return member_of(out, L.ip_of("hosta"))


def lan_by():
    """The member of the LAN client's newest connection (the client connects when told, through the coordinator)."""
    out = L.sh(f"conntrack -L -p tcp -s {RES} -d {LAN_DST} --dport 80 2>/dev/null | head -1")[1]
    return member_of(out, L.ip_of("hosta"))


def drop(rule):
    L.sh(f"nft add table inet {DROP_TABLE}; nft add chain inet {DROP_TABLE} o '{{ type filter hook output priority -400; }}'; "
         f"nft add rule inet {DROP_TABLE} o {rule} drop")


def undrop():
    L.sh(f"nft delete table inet {DROP_TABLE} 2>/dev/null")


def stop_daemon(ctx):
    p = getattr(ctx, "daemon", None)
    if p:
        p.terminate()
        try:
            p.wait(timeout=10)
        except Exception:  # noqa: BLE001 (a daemon that will not stop is killed below)
            p.kill()
    L.sh(f"pkill -x dmzd; rm -f {SOCK}")


def start_daemon(ctx):
    """dmzd serve from the staged binaries on the applied configuration: the selector, /v1/uplinks and the alerts live in the daemon (R-MWAN-7, R-MWAN-8)."""
    import os
    import subprocess
    stop_daemon(ctx)
    ctx.daemon = subprocess.Popen([os.path.join(L.HOME_DIR, "bin", "dmzd"), "serve", "--no-resolv-conf", "--config", ctx.dut.cfg_path],
                                  cwd=L.HOME_DIR, env=L.rig_env(), stdout=subprocess.DEVNULL, stderr=open(DAEMON_LOG, "w"))
    return bool(L.eventually(lambda: api("/v1/uplinks") is not None, within=40, every=1))


def d_fixture(ctx):
    ctx.sy.put("mw-mac", L.nic_mac(UP))
    d = ctx.dut = L.DUT(ctx.node, ctx.t)
    if not d.prepare():
        ctx.broken = True


def i_fixture(ctx):
    t = ctx.t
    mac = ctx.sy.get("mw-mac", timeout=180)
    L.sh(f"ip addr flush dev {ISP2_NIC}; ip link set {ISP2_NIC} up")     # the NIC is on the isolated bridge: no rig address belongs there
    rc, out = L.sh(f"python3 {FIX} setup --profile isp2 --nic {ISP2_NIC} --mode fixed --mac {mac}", timeout=120)
    t.rec("MW0.fixture", "PASS" if rc == 0 else "FAIL", out.strip().splitlines()[-1] if out.strip() else f"rc={rc}")


def d_apply(ctx):
    t, d = ctx.t, ctx.dut
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", UP)}
    rc, _ = d.apply(rigcfg.mw_single(ctx.node, macs), "MW0.apply")
    if rc:
        ctx.broken = True
        return
    up = start_daemon(ctx)
    t.rec("MW0.daemon", "PASS" if up else "FAIL", "dmzd serve answers on its socket" if up else open(DAEMON_LOG).read()[-400:])


def d_status(ctx):
    t = ctx.t
    got, st, el = wait_active([WAN], 90)          # each member is up once it has answered for its up_after (the WAN: 30 s)
    t.rec("MW1.status", "PASS" if got == [WAN] and st.get(WAN) == "up" and st.get(UP) == "up" else "FAIL",
          f"active {got}, states {st} after {el:.0f}s (want {WAN} active, both up)")
    r = L.sh("ip rule; ip route show table 201")[1]
    ok = "fwmark 0x101 lookup 201" in r and "32001:\tfrom all lookup 201" in r and "default via 100.64.78.1" in r
    t.rec("MW1.tables", "PASS" if ok else "FAIL", "the uplink's mark rule, fallback rule and DHCP default route in table 201" if ok else r[-600:])


def c_client(ctx):
    import dhcpc
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("MW0.client-ns", c.setup_ns)
    lease, t0 = None, time.time()
    while lease is None and time.time() - t0 < 120:        # the box's Kea starts during the same block: ask until it answers
        try:
            with L.in_ns(NS):
                lease = dhcpc.discover_request("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
        except dhcpc.NoReply:
            time.sleep(2)
    if lease is None:
        t.rec("MW0.client", "FAIL", "no DHCP answer from the box within 120 s")
        return
    c.configure(lease)
    t.rec("MW0.client", "PASS" if lease.ip == RES else "FAIL", f"the LAN client has {lease.ip} (want {RES})")


def c_connect(ctx):
    """A new connection from the LAN client to the CI server's http port (the box reads which member carried it)."""
    L.sh(f"curl -s -m 8 -o /dev/null http://{LAN_DST}/", ns=NS, timeout=20)


def d_traffic(ctx, tag, want):
    t = ctx.t
    box = box_by()
    lan = lan_by()
    t.rec(f"{tag}.lan", "PASS" if lan == want else "FAIL", f"the LAN client's new connection left by {lan} (want {want})")
    t.rec(f"{tag}.box", "PASS" if box == want else "FAIL", f"the box's own new connection left by {box} (want {want})")


def d_lan_clear(ctx):
    L.sh(f"conntrack -D -p tcp -s {RES} -d {LAN_DST} >/dev/null 2>&1")


def d_carrier(ctx):
    t = ctx.t
    L.sh(f"ip link set {UP} down")
    t0, st = time.time(), {}
    while time.time() - t0 < 20:
        _, st = active(api("/v1/uplinks"))
        if st.get(UP) == "down":
            break
        time.sleep(0.5)
    got, _ = active(api("/v1/uplinks"))
    t.rec("MW3.down", "PASS" if st.get(UP) == "down" and got == [WAN] else "FAIL",
          f"{UP} lost its carrier: state {st.get(UP)} after {time.time() - t0:.1f}s, active {got} (the WAN keeps carrying)")
    L.sh(f"ip link set {UP} up")
    t0 = time.time()
    while time.time() - t0 < 90:
        _, st = active(api("/v1/uplinks"))
        if st.get(UP) == "up":
            break
        time.sleep(1)
    t.rec("MW3.up", "PASS" if st.get(UP) == "up" else "FAIL", f"{UP} back: state {st.get(UP)} after {time.time() - t0:.1f}s (its up_after is 10 s)")


def d_silent(ctx):
    t = ctx.t
    drop(f'oifname "{WAN}" ip daddr {L.GATEWAY} icmp type echo-request')
    got, st, el = wait_active([UP], 25)
    t.rec("MW4.silent", "PASS" if got == [UP] else "FAIL", f"the WAN does not answer: active {got} after {el:.1f}s (its down_after is 5 s), states {st}")
    j = L.sh(f"grep 'mwan: new connections leave by {UP} (was {WAN}; down: {WAN})' {DAEMON_LOG}")[1]
    t.rec("MW4.journal", "PASS" if j.strip() else "FAIL", "one journal line names the switch and why" if j.strip() else "no switch line in the journal")
    want = [("AL-MWAN-1", WAN), ("AL-MWAN-3", "uplinks")]
    al = []
    for _ in range(25):  # the engine evaluates every 10 s (cmd/dmzd Watch): run 1908 read after 3 s and saw nothing yet
        al = firing(api("/v1/alerts"))
        if all(w in al for w in want):
            break
        time.sleep(1)
    t.rec("MW4.alerts", "PASS" if ("AL-MWAN-1", WAN) in al and ("AL-MWAN-3", "uplinks") in al else "FAIL", f"firing: {al}")


def d_silent_traffic(ctx):
    d_traffic(ctx, "MW5", UP)
    ok, o = L.reach_forgejo()
    ctx.t.rec("MW5.ci", "PASS" if ok else "FAIL", f"the CI server is reachable from sa-a while the WAN is silent (http {o})")


def d_reload(ctx):
    t = ctx.t
    L.sh("nft -f /etc/dmz/nftables.nft")
    time.sleep(8)                                  # the selector verifies its chains every 5 s
    pk = L.sh("nft list chain inet dmz mwan_pick; nft list chain inet dmz mwan_own")[1]
    ok = "0x00000101" in pk and L.ip_of("hosta") not in pk
    t.rec("MW6.reload", "PASS" if ok else "FAIL", "the selector wrote its pick again after the ruleset load (R-MWAN-7)" if ok else pk[-600:])


def d_failback(ctx):
    t = ctx.t
    undrop()
    got, st, el = wait_active([WAN], 60)
    t.rec("MW7.failback", "PASS" if got == [WAN] and el >= 25 else "FAIL",
          f"the WAN answers again: active {got} after {el:.1f}s (its up_after is 30 s; earlier would mean no hold-down)")


def d_final(ctx):
    d_traffic(ctx, "MW7", WAN)


# ================================================================== the rule model on a real box (R-FW-55, R-FW-57; Q-FW-21 phase 1; the bed's V32)
RULE_ID = "r-rig"


def mw_rules(macs, rules):
    cfg = rigcfg.mw_single("hosta", macs)
    cfg.setdefault("firewall", {})["rules"] = rules
    return cfg


def d_rule(ctx):
    """MWR1: a block rule for the LAN client's http to the CI server, in on the LAN, applied through the role."""
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", UP)}
    rule = {"id": RULE_ID, "interface": "ens19", "action": "block", "proto": "tcp", "from": RES, "to": LAN_DST, "ports": 80,
            "comment": "rig MWR"}
    rc, _ = ctx.dut.apply(mw_rules(macs, [rule]), "MWR1.apply")
    ctx.t.rec("MWR1.loaded", "PASS" if rc == 0 and "rule_r_rig" in L.sh("nft list counters table inet dmz")[1] else "FAIL",
              "the rule's named counter is in the loaded ruleset")


def c_http(ctx, tag, want_blocked):
    _, code = L.sh(f"curl -s -m 6 -o /dev/null -w '%{{http_code}}' http://{LAN_DST}/", ns=NS, timeout=20)
    code = code.strip()
    blocked = code in ("", "000")
    ctx.t.rec(tag, "PASS" if blocked == want_blocked else "FAIL",
              f"the LAN client's http to {LAN_DST}: {code or 'no answer'} (want {'blocked' if want_blocked else 'an answer'})")


def d_rule_hits(ctx):
    """MWR3: the box itself still reaches the CI server (the rule is in on the LAN only); `fw rules --json` counts the client's attempts."""
    t = ctx.t
    ok, o = L.reach_forgejo()
    t.rec("MWR3.box", "PASS" if ok else "FAIL", f"the box itself still reaches the CI server (http {o})")
    rc, out = L.sh("dmzctl fw rules ens19 --json")
    hits = None
    try:
        for row in json.loads(out)[0]["rows"]:
            if row.get("id") == RULE_ID:
                hits = row.get("hits")
    except (ValueError, LookupError, TypeError):
        pass
    t.rec("MWR3.hits", "PASS" if isinstance(hits, int) and hits > 0 else "FAIL", f"dmzctl fw rules ens19 --json: {RULE_ID} hits {hits}")


def d_rule_off(ctx):
    """MWR4: the rule removed (the document as before): the client's http answers again."""
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", UP)}
    ctx.dut.apply(rigcfg.mw_single("hosta", macs), "MWR4.apply")


def blocks():
    return [Block("fixture", {"dut": d_fixture, "isp2": i_fixture}, timeout=600),
            Block("apply", {"dut": d_apply, "client": c_client}, timeout=1500),
            Block("status", {"dut": d_status}, timeout=300),
            Block("connect", {"dut": d_lan_clear}, timeout=60),
            Block("connect-lan", {"client": c_connect}, timeout=60),
            Block("traffic", {"dut": lambda ctx: d_traffic(ctx, "MW2", WAN)}, timeout=120),
            Block("carrier", {"dut": d_carrier}, timeout=300),
            Block("silent", {"dut": d_silent}, timeout=300),
            Block("connect2", {"dut": d_lan_clear}, timeout=60),
            Block("connect2-lan", {"client": c_connect}, timeout=60),
            Block("silent-traffic", {"dut": d_silent_traffic}, timeout=120),
            Block("reload", {"dut": d_reload}, timeout=120),
            Block("failback", {"dut": d_failback}, timeout=300),
            Block("connect3", {"dut": d_lan_clear}, timeout=60),
            Block("connect3-lan", {"client": c_connect}, timeout=60),
            Block("final", {"dut": d_final}, timeout=120),
            Block("rule", {"dut": d_rule}, timeout=1500),
            Block("rule-lan", {"client": lambda ctx: c_http(ctx, "MWR2.blocked", True)}, timeout=60),
            Block("rule-hits", {"dut": d_rule_hits}, timeout=120),
            Block("rule-off", {"dut": d_rule_off}, timeout=1500),
            Block("rule-off-lan", {"client": lambda ctx: c_http(ctx, "MWR4.open", False)}, timeout=60)]


def cleanup(node, t):
    """sa-a: the silence table goes, then the rollback (networkd and the firewall as before); sa-cli gives ens19 back; isp2 tears the fixture down."""
    if node == "hosta":
        undrop()
        L.sh(f"pkill -x dmzd; rm -f {SOCK}")
        L.sh(f"ip link set {UP} up")
        import os
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli1":
        c = L.Client(node, t)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    elif node == "isp2":
        rc, out = L.sh(f"python3 {FIX} teardown --profile isp2", timeout=120)
        t.rec("cleanup.fixture", "PASS" if rc == 0 else "FAIL", out.strip()[-200:])
    else:
        t.skip("cleanup", "the coordinator changed nothing")
    return t.done()
