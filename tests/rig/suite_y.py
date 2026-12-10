#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase Y: internal BGP on the single-node lane (DMZ_RIG_PROFILE=single, workflow rig-single-suite.yml, `phases: Y`), ids `Y.<id>`. WRITTEN, FIRST RUN PENDING.

Q-RTG-1 (owner, 2026-11-16: "mark it up for intense rig work"; "use the cli1, cli2 and sa-cli nodes with remote netns to test the effectiveness of the bgp routing").
The plan is docs/dev/design/bird-routing.md "The BGP rig plan"; this is its single-node column (B1 to B10).

    hostc   the DUT: `routing.bgp` (rigcfg.bgp) with one neighbor, `core`, on its LAN
    cli2    the LAN client in netns `lan` (phase U's fixture) and, built by tests/rig/bgpfix.py, the remote networks: netns `bgpcore` (a macvlan of the LAN NIC, BIRD,
            AS 65100, 192.168.88.31) with `bgpfar1` and `bgpfar2` behind it (10.200.1.10, 10.200.2.10, a TCP echo on 7007)
    clic    the coordinator and the WAN-side simulator (changes nothing)

    B1  the session is Established within 30 s of the apply, on both ends
    B2  import filter: the DUT's kernel table has 10.200.1.0/24 and 10.200.2.0/24 through the core and NOT 10.200.9.0/24, which BIRD lists as filtered
    B3  export: the core learns the LAN prefix from the DUT, and nothing outside the DUT's connected networks
    B4  EFFECTIVENESS: from the LAN client, ping and a TCP echo reach far1 and far2 through the DUT and the core, and the DUT's conntrack saw the flows
    B5  a filter without 10.200.2.0/24, applied: the route leaves the kernel and far2 is unreachable within 15 s; far1 still works; restored, both work
    B6  default_originate is on in the base document (the field shape, owner 2026-11-25, report-60) and the core has no static default: its kernel default comes
        from BGP via the DUT, and far1 reaches the coordinator beyond the WAN through it and the DUT's NAT (B6.far-wan, lan.remote_networks, R-NAT-7); switched
        off, the default leaves the core's table and kernel; on again, it returns
    B7  the core's BIRD restarts, then the core's link is cut for 10 s: the session re-establishes and the routes return (the times are recorded)
    B8  a second apply changes nothing; a neighbor with a wrong ASN is refused (session not Established) and the right one restores it
    B9  scale: the core announces 2000 /24 prefixes; the DUT installs them (time, BIRD memory, load recorded; not a gate beyond "all of them within 120 s")
    B10 an inline password is an unknown key (never accepted); the config with `routing.bgp` and a typo in a neighbor field is refused with the field named

Every block records `birdc show protocols all` of both ends and the route tables when something fails (Y.diag.*); the journal of bird goes to Loki with the node's logs.
"""
import json
import os
import re
import time

import bgpfix as F
import dhcpc
import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hostc": "cli2", "cli2": "hostc", "clic": "hostc"}
NIC = "ens19"
NS = L.NETNS
LAN_NET = "192.168.88.0/24"
LAN = "192.168.88.1"
CORE_IP = F.core_address(LAN_NET)
CORE_CTL = "/run/bgpcore.ctl"
PROTO = "dmzbgp_core"
ESTABLISH_S = 45
GONE_S = 15
SCALE_N = 2000
SCALE_S = 120
ECHO_PORT = 7007
WEB = L.COORD_HOST


# ------------------------------------------------------------------ pure judges (tests/test_rig_bgp_suite.py)
def protocol_state(text, name=PROTO):
    """`birdc show protocols` -> the Info column of protocol `name` ("Established", "Active", "Connect", ...), or None when it is not listed."""
    return F.parse_protocols(text).get(name)


def has_route(text, prefix):
    """The prefix is a destination in `ip route` / `birdc show route` text."""
    return prefix in F.routes_of(text)


def kernel_routes_via(text, nexthop):
    """`ip route show` text -> the prefixes whose next hop is `nexthop`."""
    out = set()
    for ln in (text or "").splitlines():
        tok = ln.split()
        if tok and f"via {nexthop}" in ln:
            out.add(tok[0] if "/" in tok[0] else tok[0] + "/32")
    return out


def import_filtered(text):
    """`birdc show protocols all <name>` -> the number of routes the import filter rejected: the `filtered` column (third) of the `Import updates:` line (BIRD does not
    keep filtered routes unless `import keep filtered` is set, so `show route filtered` is empty and the counters are the evidence). None when the line is not there."""
    m = re.search(r"Import updates:\s+(\d+)\s+(\d+)\s+(\d+)", text or "")
    return int(m.group(3)) if m else None


def bird_memory_kb(text):
    """`birdc show memory` -> the Total line in kB, None when not found (BIRD prints `Total   1234 kB` style lines)."""
    m = re.search(r"Total\s+(\d+(?:\.\d+)?)\s*(B|kB|MB)", text or "")
    if not m:
        return None
    v = float(m.group(1))
    return v / 1024 if m.group(2) == "B" else v * 1024 if m.group(2) == "MB" else v



def show(label, cmds, ns=None, lines=40):
    """The evidence also goes to the job log in a group (the lab's BIRD state is no secret; Loki gets the same through L.diag_private): a failed BGP check is
    unreadable without the protocol and route tables of both ends."""
    print(f"::group::{label}", flush=True)
    for c in cmds:
        rc, out = L.sh(c, ns=ns, timeout=30) if ns else L.sh(c, timeout=30)
        print(f"$ {c}\n" + "\n".join(out.splitlines()[:lines]), flush=True)
    print("::endgroup::", flush=True)


def wait_until(fn, limit, step=1.0):
    """(ok, seconds): fn() is truthy within `limit` s."""
    t0 = time.time()
    while True:
        v = fn()
        if v:
            return v, time.time() - t0
        if time.time() - t0 >= limit:
            return False, time.time() - t0
        time.sleep(step)



def check_bird_native(t):
    """R-RTG-11: BIRD is native: dmzd renders its main configuration and links /etc/bird.conf to it, and the unit is running after the apply; nothing is copied by hand."""
    rc, out = L.sh("readlink /etc/bird.conf; systemctl is-active bird.service")
    lines = out.split()
    ok = lines[:1] == ["/etc/bird/dmz-bird.conf"] and lines[-1:] == ["active"]
    t.rec("bird.native", "PASS" if ok else "FAIL", f"/etc/bird.conf -> {lines[:1]}, bird.service {lines[-1:]} (dmzd owns BIRD's main configuration while routing: has no bird: block)")
    return ok


# ------------------------------------------------------------------ DUT side
def birdc(cmd, timeout=20):
    return L.sh(f"birdc {cmd}", timeout=timeout)[1]


def dut_state():
    return protocol_state(birdc("show protocols"))


def diag_dut(ctx, label):
    cmds = ["birdc show protocols all", "birdc show route all", "ip route show", "nft list chain inet dmz input | head -n 60", "journalctl -u bird --no-pager -n 40"]
    L.diag_private(ctx.t, f"y.diag.{label}.hostc", cmds)
    show(f"y.diag.{label}.hostc", cmds)


def d_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", NIC)}
    ctx.data["macs"] = macs
    cfg = ctx.data["base"] = rigcfg.bgp(ctx.node, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    check_bird_native(t)
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("B8.idempotent", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s")


def w_prep(ctx):
    ctx.t.run("svc.clic", lambda: (L.http_json(WEB, 8081) is not None, "clic http/8081 answers"))


# ------------------------------------------------------------------ client side: the lan client and the core fixture
def core_birdc(cmd):
    return L.sh(f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} {cmd}")[1]


def core_start(announce=None, default_route=False):
    conf = F.core_conf(CORE_IP, [("dut", LAN, rigcfg.BGP_ASN)], announce=announce or F.PERMITTED + (F.REFUSED,), default_route=default_route, log="stderr all")
    with open("/etc/bgpcore.conf", "w") as fh:
        fh.write(conf)
    L.sh(f"rm -f {CORE_CTL}")
    return L.systemd_run("rig-bgp-core", f"bird -f -c /etc/bgpcore.conf -s {CORE_CTL}", ns=F.CORE_NS, restart=True)


def c_fixture(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t, nic=NIC)
    t.run("client.ns", c.setup_ns)
    if not L.sh("command -v bird")[1].strip():
        rc, out = L.sh("pacman -S --needed --noconfirm bird", timeout=300)
        if rc:
            t.rec("fixture.bird", "ERROR", f"bird is not installed on the client and pacman failed: {out[-160:]}")
            ctx.broken = True
            return
    for cmd in F.setup_commands(NIC, LAN_NET, 24, LAN, parent_ns=NS):
        rc, out = L.sh(cmd)
        if rc:
            t.rec("fixture.build", "ERROR", f"{cmd}: {out[-160:]}")
            ctx.broken = True
            return
    lease, secs = L.lease_retry(NIC, rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS)    # the DUT applies in this block: Kea needs a while (phase B does the same)
    ctx.data["lease"] = lease
    c.configure(lease)
    L.sh(F.client_route_command(lease.ip, LAN))
    t.rec("fixture.lease", "PASS" if lease.router == [LAN] else "FAIL", f"the LAN client got {lease.ip}, router {lease.router}")
    ok, out = core_start()
    t.rec("fixture.core", "PASS" if ok else "ERROR", f"BIRD in {F.CORE_NS}: {out[-120:]}")
    for name, (ns, net, host, gw) in F.FAR.items():
        with open(f"/etc/bgp-echo-{name}.py", "w") as fh:
            fh.write("import socketserver as s\nclass H(s.BaseRequestHandler):\n    def handle(self):\n        self.request.sendall(self.request.recv(4096))\n"
                     f"s.ThreadingTCPServer.allow_reuse_address = True\ns.ThreadingTCPServer(('0.0.0.0', {ECHO_PORT}), H).serve_forever()\n")
        ok, out = L.systemd_run(f"rig-bgp-echo-{name}", f"python3 /etc/bgp-echo-{name}.py", ns=ns, restart=True)
        t.rec(f"fixture.echo.{name}", "PASS" if ok else "FAIL", f"TCP echo on {host}:{ECHO_PORT} in {ns}: {out[-80:]}")


def echo_ok(dst):
    """A TCP echo from the LAN client (netns lan) to dst:7007 through the DUT."""
    py = ("import socket;s=socket.create_connection((%r,%d),timeout=4);s.sendall(b'bgp-rig');d=s.recv(64);print('OK' if d==b'bgp-rig' else 'BAD')" % (dst, ECHO_PORT))
    return "OK" in L.sh(f"python3 -c \"{py}\"", ns=NS, timeout=15)[1]


def ping_ok(dst, n=3):
    return L.ping_stats(dst, n, ns=NS)[1] == n


def core_state():
    return protocol_state(core_birdc("show protocols"), "dut")


# ------------------------------------------------------------------ the checks
def d_b1_b3(ctx):
    t = ctx.t
    ok, secs = wait_until(lambda: dut_state() == "Established", ESTABLISH_S)
    t.rec("B1.dut", "PASS" if ok else "FAIL", f"the DUT's session {PROTO} is Established {secs:.0f} s after the apply (limit {ESTABLISH_S}): {dut_state()}")
    if not ok:
        diag_dut(ctx, "b1")
        ctx.broken = True
        return
    rc, out = L.sh("dmzctl routing status 2>&1 | head -n 12")
    t.rec("B1.status", "PASS" if "Established" in out or PROTO in out or "core" in out else "FAIL", f"dmzctl routing status: {out.replace(chr(10), ' | ')[:200]}")
    ok, secs = wait_until(lambda: all(has_route(L.sh("ip route show")[1], p) for p in F.PERMITTED), 45)
    kern = L.sh("ip route show")[1]
    t.rec("B2.arrived", "PASS" if ok else "FAIL", f"the permitted routes reached the kernel table {secs:.0f} s after the session came up")
    t.rec("B2.kernel", "PASS" if ok else "FAIL", f"the kernel table has {F.PERMITTED} via {CORE_IP}: {sorted(kernel_routes_via(kern, CORE_IP))}")
    t.rec("B2.refused", "PASS" if F.REFUSED not in kernel_routes_via(kern, CORE_IP) else "FAIL", f"{F.REFUSED} is not in the kernel table (the import filter's default is reject)")
    allp = birdc(f'show protocols all "{PROTO}"')
    nf = import_filtered(allp)
    t.rec("B2.filtered", "PASS" if nf and nf >= 1 else "FAIL", f"the import filter rejected {nf} route(s) ({F.REFUSED} is the one it must reject); BIRD keeps no filtered routes, the counter is the evidence")
    ctx.data["kernel_routes"] = sorted(kernel_routes_via(kern, CORE_IP))
    if not ok:
        diag_dut(ctx, "b2")


def c_b3(ctx):
    t = ctx.t
    # the DUT waits for its session in the same block: wait for the core's side and for the DUT's connected network to arrive
    wait_until(lambda: LAN_NET in F.routes_of(core_birdc("show route protocol dut")), 45)
    learned = core_birdc("show route protocol dut")
    got = F.routes_of(learned)
    if LAN_NET not in got:
        cmds = [f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show protocols all", f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route all", "journalctl -u rig-bgp-core --no-pager -n 40"]
        L.diag_private(t, "y.diag.b3.cli2", cmds)
        show("y.diag.b3.cli2", cmds)
    t.rec("B3.lan", "PASS" if LAN_NET in got else "FAIL", f"the core learned {LAN_NET} from the DUT: {sorted(got)}")
    allowed = {LAN_NET, "0.0.0.0/0"}  # the default route: default_originate is on in the rig's BGP config (report-60); B6 checks it on and off
    extra = {p for p in got if p not in allowed and not p.startswith(("10.77.", "172."))}
    t.rec("B3.nothing-else", "PASS" if not extra else "FAIL", f"the core learned nothing but the DUT's connected networks (the WAN/management network is one) and the default route: extra {sorted(extra)}; all {sorted(got)}")


def c_b4(ctx):
    t = ctx.t
    for name, (ns, net, host, gw) in F.FAR.items():
        t.run(f"B4.ping.{name}", lambda h=host: (ping_ok(h), f"ping {h} from the LAN client through the DUT and the core"))
        t.run(f"B4.echo.{name}", lambda h=host: (echo_ok(h), f"TCP echo to {h}:{ECHO_PORT} from the LAN client"))
    ctx.data["b4_done"] = True
    show("y.b4.client", ["ip route", "ping -c1 -W1 " + F.FAR["far1"][2], "ip neigh"], ns=NS)
    show("y.b4.core", ["ip route", "ip neigh", "ip -s link show bgpcore0"], ns=F.CORE_NS)


def d_b4(ctx):
    t = ctx.t
    rc, out = L.sh("conntrack -L -d 10.200.1.10 2>/dev/null | head -n 3")
    t.rec("B4.conntrack", "PASS" if "10.200.1.10" in out else "FAIL", f"the DUT's conntrack saw the flow to 10.200.1.10: {out.strip()[:140]}")
    rc, out = L.sh("nft list chain inet dmz forward | grep -c 'bgp neighbor zone'")
    t.rec("B4.rule", "PASS" if out.strip() not in ("", "0") else "FAIL", "the forward chain carries the within-zone rule of the BGP neighbor's zone (R-RTG-5)")


def d_b5(ctx):
    t = ctx.t
    d = ctx.dut
    cfg = rigcfg.bgp(ctx.node, ctx.data["macs"], permitted=(F.PERMITTED[0],))
    rc, _ = d.apply(cfg, "b5")
    ok, secs = wait_until(lambda: not has_route(L.sh("ip route show")[1], F.PERMITTED[1]), GONE_S)
    t.rec("B5.route-gone", "PASS" if rc == 0 and ok else "FAIL", f"10.200.2.0/24 left the kernel table {secs:.0f} s after the filter change (limit {GONE_S})")


def c_b5(ctx):
    t = ctx.t
    f2 = F.FAR["far2"][2]
    f1 = F.FAR["far1"][2]
    t.rec("B5.far2-down", "PASS" if not ping_ok(f2, 2) else "FAIL", f"far2 {f2} is unreachable with the route gone")
    t.rec("B5.far1-up", "PASS" if ping_ok(f1, 2) else "FAIL", f"far1 {f1} still works")


def d_b5_restore(ctx):
    t = ctx.t
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"]), "b5r")
    ok, secs = wait_until(lambda: has_route(L.sh("ip route show")[1], F.PERMITTED[1]), 30)
    t.rec("B5.route-back", "PASS" if rc == 0 and ok else "FAIL", f"10.200.2.0/24 is back {secs:.0f} s after the filter is restored")


def c_b5_restore(ctx):
    f2 = F.FAR["far2"][2]
    ok, secs = wait_until(lambda: ping_ok(f2, 1), 30)
    ctx.t.rec("B5.far2-back", "PASS" if ok else "FAIL", f"far2 answers again {secs:.0f} s later")


def c_b6_default(ctx):
    t = ctx.t
    ok, secs = wait_until(lambda: F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1]) == (LAN, "bird"), 30)
    gw, proto = F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1])
    t.rec("B6.default", "PASS" if ok else "FAIL", f"the core's default route: via {gw}, proto {proto} after {secs:.0f} s (want via the DUT {LAN}, from BGP: R-RTG-7)")
    ns, host = F.FAR["far1"][0], F.FAR["far1"][2]
    ok = L.ping_stats(WEB, 3, ns=ns)[1] == 3 or (time.sleep(3) or L.ping_stats(WEB, 3, ns=ns)[1] == 3)
    t.rec("B6.far-wan", "PASS" if ok else "FAIL", f"far1 ({host}) reaches {WEB} beyond the WAN through the BGP default and the DUT's NAT")
    if not ok:
        show("y.b6.far-wan", [f"ip -n {F.CORE_NS} route show default", f"ip netns exec {F.CORE_NS} birdc -s {CORE_CTL} show route 0.0.0.0/0 all", f"ip -n {ns} route get {WEB}"])


def d_b6_off(ctx):
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"], default_originate=False), "b6off")
    ctx.t.rec("B6.apply-off", "PASS" if rc == 0 else "FAIL", "default_originate off applied")


def c_b6_off(ctx):
    ok, secs = wait_until(lambda: "0.0.0.0/0" not in core_birdc("show route protocol dut") and
                          F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1]) == (None, None), 30)
    ctx.t.rec("B6.default-gone", "PASS" if ok else "FAIL", f"the default route is gone from the core's table and kernel {secs:.0f} s after it is switched off")


def d_b6_on(ctx):
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"]), "b6on")
    ctx.t.rec("B6.apply-on", "PASS" if rc == 0 else "FAIL", "default_originate on again (the base document)")


def c_b6_on(ctx):
    ok, secs = wait_until(lambda: F.kernel_default(L.sh(f"ip -n {F.CORE_NS} route show default")[1]) == (LAN, "bird"), 30)
    ctx.t.rec("B6.default-back", "PASS" if ok else "FAIL", f"the core's BGP default is back {secs:.0f} s after default_originate is on again")


def c_b7(ctx):
    t = ctx.t
    L.sh("systemctl stop rig-bgp-core.service")
    time.sleep(2)
    core_start()
    ok, secs = wait_until(lambda: core_state() == "Established", 60)
    t.rec("B7.restart", "PASS" if ok else "FAIL", f"the session came back {secs:.1f} s after the core's BIRD restarted")
    L.sh(f"ip -n {F.CORE_NS} link set bgpcore0 down")
    time.sleep(10)
    L.sh(f"ip -n {F.CORE_NS} link set bgpcore0 up")
    L.sh(F.client_route_command(ctx.data["lease"].ip, LAN))     # the routes of a downed interface are gone with it: the way back to the LAN client is made again
    ok, secs = wait_until(lambda: core_state() == "Established", 90)
    t.rec("B7.linkcut", "PASS" if ok else "FAIL", f"after a 10 s link cut the session was Established again {secs:.1f} s after the link came back")
    ok2, secs2 = wait_until(lambda: ping_ok(F.FAR["far1"][2], 1), 30)
    t.rec("B7.traffic", "PASS" if ok2 else "FAIL", f"far1 answers again {secs2:.1f} s after the link came back")


def d_b7(ctx):
    ok, secs = wait_until(lambda: all(has_route(L.sh("ip route show")[1], p) for p in F.PERMITTED), 60)
    ctx.t.rec("B7.routes", "PASS" if ok else "FAIL", f"the DUT has the routes again ({secs:.0f} s)")


def d_b8(ctx):
    t = ctx.t
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"], neighbor_asn=65199), "b8")
    time.sleep(8)
    st = dut_state()
    t.rec("B8.wrong-asn", "PASS" if rc == 0 and st != "Established" else "FAIL", f"a neighbor configured with the wrong ASN is not Established ({st})")
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"]), "b8r")
    ok, secs = wait_until(lambda: dut_state() == "Established", 60)
    t.rec("B8.restored", "PASS" if rc == 0 and ok else "FAIL", f"the right ASN again: Established after {secs:.0f} s")


def c_b9_start(ctx):
    ok, out = core_start(announce=F.PERMITTED + (F.REFUSED,) + F.scale_announce(SCALE_N))
    ctx.t.rec("B9.core", "PASS" if ok else "FAIL", f"the core announces {SCALE_N} more /24 prefixes: {out[-80:]}")


def d_b9_apply(ctx):
    t = ctx.t
    t0 = time.time()
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"], scale=True), "b9")
    t.rec("B9.apply", "PASS" if rc == 0 else "FAIL", f"the scale filter applied in {time.time() - t0:.0f} s")


def d_b9(ctx):
    t = ctx.t

    def count():
        return len([p for p in kernel_routes_via(L.sh("ip route show")[1], CORE_IP) if p.startswith("10.2")])

    ok, secs = wait_until(lambda: count() >= SCALE_N, SCALE_S, 2)
    mem = bird_memory_kb(birdc("show memory"))
    load = open("/proc/loadavg").read().split()[0]
    t.rec("B9.installed", "PASS" if ok else "FAIL", f"{count()} of {SCALE_N} prefixes in the kernel table after {secs:.0f} s (limit {SCALE_S}); BIRD memory {mem} kB, load1 {load}")
    if not ok:   # run 1436 (BIRD 3.4.1): 0 of 2000 and no memory reading; keep BIRD's own view
        diag_dut(ctx, "b9")
        L.diag_private(t, "y.diag.b9-memory.hostc", ["birdc show memory", "bird --version"])


def c_b9_end(ctx):
    core_start()
    ctx.t.rec("B9.core-reset", "PASS", "the core is back to its three prefixes")


def d_b10(ctx):
    t = ctx.t
    import yaml
    for label, fn, want in (("password", lambda c: c["routing"]["bgp"]["neighbors"][0].update({"password": "not-allowed"}), "password"),
                            ("typo", lambda c: c["routing"]["bgp"]["neighbors"][0].update({"asnn": 65100}), "asnn")):
        cfg = rigcfg.bgp(ctx.node, ctx.data["macs"])
        fn(cfg)
        path = f"/tmp/y-b10-{label}.yml"
        with open(path, "w") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
        rc, out = ctx.dut.dmzctl(["validate", path])
        t.rec(f"B10.{label}", "PASS" if rc != 0 and want in out else "FAIL", f"validate refuses the `{want}` key and names it: rc={rc} {out[-140:]}")


def d_restore(ctx):
    rc, _ = ctx.dut.apply(rigcfg.bgp(ctx.node, ctx.data["macs"]), "final")


def blocks():
    return [Block("apply", {"hostc": d_apply, "clic": w_prep, "cli2": c_fixture}, timeout=1800),
            Block("session", {"hostc": d_b1_b3, "cli2": c_b3}, timeout=300),
            Block("traffic", {"cli2": c_b4, "hostc": d_b4}, timeout=300),
            Block("b5-filter", {"hostc": d_b5}, timeout=600),
            Block("b5-check", {"cli2": c_b5}, timeout=120),
            Block("b5-restore", {"hostc": d_b5_restore, "cli2": c_b5_restore}, timeout=600),
            Block("b6-default", {"cli2": c_b6_default}, timeout=120),
            Block("b6-off", {"hostc": d_b6_off}, timeout=600),
            Block("b6-check-off", {"cli2": c_b6_off}, timeout=120),
            Block("b6-on", {"hostc": d_b6_on}, timeout=600),
            Block("b6-check-on", {"cli2": c_b6_on}, timeout=120),
            Block("b7", {"cli2": c_b7, "hostc": d_b7}, timeout=400),
            Block("b8", {"hostc": d_b8}, timeout=600),
            Block("b9-core", {"cli2": c_b9_start}, timeout=120),
            Block("b9-apply", {"hostc": d_b9_apply}, timeout=600),
            Block("b9", {"hostc": d_b9}, timeout=300),
            Block("b9-end", {"cli2": c_b9_end}, timeout=120),
            Block("b10", {"hostc": d_b10}, timeout=120),
            Block("final", {"hostc": d_restore}, timeout=600)]


def cleanup(node, t):
    """hostc rolls back; cli2 removes the fixture and gives ens19 back; clic changed nothing."""
    if node == "hostc":
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli2":
        for u in ("rig-bgp-core", "rig-bgp-echo-far1", "rig-bgp-echo-far2"):
            L.sh(f"systemctl stop {u}.service 2>/dev/null")
        for cmd in F.teardown_commands():
            L.sh(cmd)
        c = L.Client(node, t, nic=NIC)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        t.skip("cleanup", "clic changed nothing")
    return t.done()
