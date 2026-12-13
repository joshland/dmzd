#!/usr/bin/env python3
"""Phase B: high availability. hosta (primary) + hostb (secondary) are one gateway on isonet1 and the client
net: WAN VIP 10.77.5.170, LAN VIP 192.168.17.1 (the clients' gateway), VRRP and conntrackd over ens20
(isomesh). cli1 runs a web service; cliw reaches it through the WAN VIP, and is the observer for failover.

Covers TEST-PLAN L-ha: VIP ownership, failover time, session survival, Kea hot standby, `dmzctl ha`,
the web service on cli1 with HA (phase A has it without). Ids are `B.<id>`.

The last blocks add IPv6 to the pair (docs/spec/ipv6.md; ids `V6.*`): a 6in4 tunnel to cliw (the broker's server end, pointing at the WAN VIP)
and a routed /64 on the LAN. V6.state: the master has the tunnel up, the shared gateway address ::1 and radvd, the standby none of them.
V6.ra/gw/dns/out: cli1 gets a SLAAC address from the master's radvd and reaches the shared gateway, its DNS and the address behind the broker.
V6.R: a soft failover moves all three to hostb and back to hosta; cli1's pings to the address behind the broker resume (the outage is measured).
V6.flow/sync/session: an IPv6 TCP connection to a server behind the broker; the standby's conntrackd cache holds it (V6.sync) and it survives the soft and the
hard failover (V6.session). V6.H: the same timeline with keepalived stopped on hosta.
V6.broker: each node that became master told the broker (the update stub on cliw saw every call, all authenticated).

Opt-in (`he: on` in tests/rig/SUITE, docs/ci/TEST-PLAN.md 1.9; `he-hold: <s>` keeps cli1 reachable for pings from outside): the REAL Hurricane Electric
tunnel under VRRP (ids `H.*`). The tunnel's local address is the WAN VIP, so the perimeter mapping never changes: H.state/pieces/server on the master,
H.ra/gw/ping/address/https for cli1 behind the pair, H.R a soft failover (hostb ends the tunnel, the outage is measured, hosta takes it back),
H.hold/inbound the ping window and the pinhole counter on the master.
"""
import json
import os
import re
import threading
import time

import dhcpc
import hesecrets as HS
import irttblocks as IB
import irttflow as IF
import rigcfg
import suitelib as L
from suite_a import LongFlow, jfield, INFO as A_INFO
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
LAN = "192.168.17.1"
RES = "192.168.17.50"
VIP = L.VIP_WAN
NS = L.NETNS
WEB = L.COORD_HOST
SPARE = L.SPARES[2]
IRTT_DIR = "/var/tmp/b-irtt"
IRTT_CLIENTS = ["cli1", "cliw"]
IRTT_IP = {"cli1": RES, "cliw": WEB}      # cli1's reserved lease (H3 asserts it), cliw's address on the WAN network (L.COORD_HOST); the server is the coordinator's (suite.py coord-start)
IRTT_SECONDS = 56                         # the 52 s timeline plus the start-up of the probe
IRTT_MAX_OUTAGE_MS = 45000                # failover/takeback: the same silence limit as phase F manual
SECRET = "righa-17"        # VRRP PASS is limited to 8 characters (the role now says so)


def ha_state(d):
    rc, out = d.dmzctl(["ha", "status"])
    m = re.search(r"^state\s+(\w+)", out, re.M)
    return (m.group(1) if m else None), out


def wait_state(d, want, timeout=45):
    end = time.time() + timeout
    st = None
    while time.time() < end:
        st, _ = ha_state(d)
        if st == want:
            return st
        time.sleep(2)
    return st


def b_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    import os
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:         # Q-HA-27: the VIP pair's guard key, the same on both nodes
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    cfg = ctx.data["base"] = rigcfg.ha(ctx.node, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    if not L.pair_now(ctx, d):                          # Q-HA-28: a new pair is paired before the checks that need the standby's Kea
        ctx.t.rec("B.pair", "FAIL", f"{ctx.node}: the pair did not pin or the apply after it failed (see the log above)")
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")
    if m and m.group(1) != "0":
        L.print_changes(out)


def w_prep(ctx):
    ctx.t.run("svc.cliw", lambda: (L.http_json(WEB, 8081) is not None, "cliw services answer"))


def d_haup(ctx):
    t, d = ctx.t, ctx.dut
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    st = wait_state(d, want, 60)
    t.rec("L.state", "PASS" if st == want else "FAIL", f"{ctx.node} is {st} (want {want}: the primary preempts)")
    rc, out = d.dmzctl(["ha", "status"])
    held = {lab: ("held here" in ln) for ln in out.splitlines() for lab in ("lan", "wan") if ln.strip().startswith(lab)}
    t.rec("L.vips", "PASS" if all(held.values()) == (want == "MASTER") and held else "FAIL",
          f"shared addresses held here: {held} on the {want}")
    t.rec("L.peer", "PASS" if "reachable on" in out and "NOT" not in out else "FAIL", "the peer answers on the HA link")
    # R-HA-27: the verdict is the evidence; a NOT ready here is a real finding, so its reasons go in the text
    ready = "failover     ready" in out
    why = "; ".join(ln.strip()[2:] for ln in out.splitlines() if ln.startswith("  - ")) or "no reason printed"
    t.rec("L.ready", "PASS" if ready else "FAIL", f"{ctx.node} failover verdict: {'ready' if ready else 'NOT ready: ' + why}")
    # R-HA-29: notify.sh recorded the role changes; the last one is the state this node is in
    rc, hist = d.dmzctl(["ha", "history", "--json"])
    last = {}
    for ln in hist.splitlines():
        try:
            last = json.loads(ln)
        except ValueError:
            pass
    t.rec("L.history", "PASS" if last.get("to") == want and last.get("cause") else "FAIL",
          f"{ctx.node} role history ends with {last or hist.strip()[:120]!r} (want to={want})")
    t.rec("L.keepalived", "PASS" if L.sh(["systemctl", "is-active", "keepalived"])[1] == "active" else "FAIL", "keepalived active")
    t.rec("L.conntrackd", "PASS" if L.sh(["systemctl", "is-active", "conntrackd"])[1] == "active" else "FAIL", "conntrackd active")
    rc, out = d.dmzctl(["dhcp", "status"])
    t.rec("L.kea-ha", "PASS" if rc == 0 and re.search(r"\bHA\b|hot-standby|partner|standby", out) else "FAIL",
          "dhcp status shows the HA state: " + " | ".join(out.splitlines()[-6:]))
    t.rec("L.ssh-mgmt", "PASS" if L.reach_forgejo()[0] else "FAIL", "node still reaches CI")


def c_clients(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    lease, secs = L.lease_retry("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS)
    t.rec("L.kea-start", "PASS", f"first lease from the HA pair after {secs:.0f}s")
    c.lease = lease
    c.configure(lease)
    t.rec("H3", "PASS" if lease.ip == RES else "FAIL", f"reserved client got {lease.ip}")
    t.rec("L.gateway", "PASS" if lease.router == [LAN] else "FAIL", f"DHCP router is the LAN VIP: {lease.router} (want {LAN})")
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cli1 --bind {lease.ip} "
                            f"--http 80 --tcp 9000 --udp 5353 --hold 9002", ns=NS)
    t.rec("svc.client", "PASS" if ok else "FAIL", f"web service on {lease.ip}")
    t.run("client.vip", lambda: (L.ping_stats(LAN, 3, ns=NS)[1] == 3, f"the LAN VIP {LAN} answers"))
    t.run("client.nat", lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3, "cliw reachable through the pair"))


def w_vip(ctx):
    t = ctx.t
    t.run("vip.ping", lambda: (L.ping_stats(VIP, 3)[1] == 3, f"WAN VIP {VIP} answers ping"))
    j = L.http_json(VIP, 8080)
    t.rec("vip.web", "PASS" if jfield(j, "service") == "cli1" else "FAIL", f"web service on cli1 through the WAN VIP: {j}")
    r = L.udp_echo(VIP, 5353)
    t.rec("vip.udp", "PASS" if r and r.startswith("cli1") else "FAIL", f"udp forward through the VIP: {r!r}")
    t.rec("vip.ssh", "PASS" if L.tcp_probe(VIP, 22) == "open" else "FAIL", "ssh on the WAN VIP (wan_to_local has ssh)")
    t.rec("vip.closed", "PASS" if L.tcp_probe(VIP, 8443) == "dropped" else "FAIL", "other ports on the VIP are dropped")
    for node in ("hosta", "hostb"):
        j = L.http_json(L.ip_of(node), 8080, timeout=3)
        t.rec(f"{node}.own-addr", "PASS", f"info: forward via the node's own address {L.ip_of(node)}: {'works' if j else 'no answer (return path is the VIP)'}")


def c_obs(ctx):
    j = L.http_json(WEB, 8081, ns=NS)
    ctx.t.rec("egress.unpinned", "PASS" if jfield(j, "client") in (VIP, "10.77.5.160") else "FAIL",
              f"info: cliw sees LAN clients as {jfield(j, 'client')} (VIP {VIP}, hosta {L.ip_of('hosta')})")


def timeline(ctx, start_fn, end_fn, label, vip_probe, egress_probe, irtt_event=None):
    """50 s: baseline, take hosta down, hostb carries the traffic, bring hosta back (preempt). With `irtt_event` cli1 runs a voice stream to cliw across the
    whole round (irtt, IB) and judges it at the end: ids `B.irtt.<event>.voice.cli1-cliw`, the longest outage in ms is the finding (max_outage_ms only)."""
    t = ctx.t
    if ctx.node == "cli1" and irtt_event and IB.have_irtt(ctx, f"irtt.{irtt_event}.voice"):
        IB.start_probes(ctx, IRTT_CLIENTS, IRTT_IP, IRTT_DIR + "/" + irtt_event, "voice", IRTT_SECONDS, ns=NS)
    probers = []
    if ctx.node == "cliw":
        probers.append(("vip-web", L.Prober(lambda: (L.http_json(VIP, 8080, timeout=1) or {}).get("service") or None, 0.2)))
    if ctx.node == "cli1":
        probers.append(("egress", L.Prober(lambda: (L.http_json(WEB, 8081, timeout=1, ns=NS) or {}).get("client") or None, 0.2, ns=NS)))
    for _, p in probers:
        p.start()
    t0 = time.time()
    if ctx.node == "hosta":
        time.sleep(10)
        start_fn(ctx)
        time.sleep(15)
        t.rec(f"{label}.hosta-state", "PASS" if ha_state(ctx.dut)[0] in ("BACKUP", "FAULT", "STOP", None) else "FAIL",
              f"hosta after taking it down: {ha_state(ctx.dut)[0]}")
        end_fn(ctx)
        wait_state(ctx.dut, "MASTER", 40)
        t.rec(f"{label}.preempt", "PASS" if ha_state(ctx.dut)[0] == "MASTER" else "FAIL", "hosta took the VIPs back (preempt)")
    elif ctx.node == "hostb":
        time.sleep(26)
        st = ha_state(ctx.dut)[0]
        t.rec(f"{label}.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} while hosta is down")
        held = "held here" in "".join(ln for ln in ha_state(ctx.dut)[1].splitlines() if ln.strip().startswith("wan"))
        t.rec(f"{label}.vip-moved", "PASS" if held else "FAIL", "the WAN VIP is on hostb")
        time.sleep(max(0, 50 - (time.time() - t0)))
        t.rec(f"{label}.back", "PASS" if wait_state(ctx.dut, "BACKUP", 30) == "BACKUP" else "FAIL", "hostb went back to BACKUP")
    else:
        time.sleep(max(0, 52 - (time.time() - t0)))
    time.sleep(max(0, 52 - (time.time() - t0)))
    for name, p in probers:
        p.stop()
        p.join(timeout=5)
        outs = p.outages()
        worst = max((l for _, l in outs), default=0.0)
        n = len(p.records)
        t.rec(f"{label}.{name}.outage", "PASS" if worst < 5.0 and n > 100 else "FAIL",
              f"{n} probes, longest outage {worst:.1f}s (want < 5 s), gaps {[(round(s), round(l, 1)) for s, l in outs]}")
        if name == "egress":
            seen = sorted(set(p.values()))
            ctx.data[f"{label}.sources"] = seen
            if egress_probe:
                egress_probe(ctx, seen)
    if ctx.node == "cli1" and irtt_event and IF.binary():
        IB.verify(ctx, f"irtt.{irtt_event}.voice", IRTT_CLIENTS, IRTT_IP, IRTT_DIR + "/" + irtt_event, "voice", {"max_outage_ms": IRTT_MAX_OUTAGE_MS}, 60,
                  tag=f"B.irtt.{irtt_event}.voice")


def soft_start(ctx):
    ctx.dut.dmzctl(["ha", "failover", "--wait", "20"])


def soft_end(ctx):
    ctx.dut.dmzctl(["ha", "maintenance", "off"])


def hard_start(ctx):
    L.sh("systemctl stop keepalived")


def hard_end(ctx):
    L.sh("systemctl start keepalived")


def r1(ctx):
    timeline(ctx, soft_start, soft_end, "R1", None,
             lambda c, seen: c.t.rec("R1.egress-sources", "PASS", f"info: unpinned, cliw saw the LAN client as {seen}"), irtt_event="failover")


def r2(ctx):
    def chk(c, seen):
        c.t.rec("R2.egress-pinned", "PASS" if seen == [VIP] else "FAIL",
                f"pinned to the VIP: cliw saw only {seen} through the hard failover (want [{VIP}])")

    timeline(ctx, hard_start, hard_end, "R2", None, chk, irtt_event="hard")


def d_pin(ctx):
    ctx.dut.edit(["fw", "snat", "add", "--from", RES, "--wan-ip", VIP], "snat-vip")


def c_flow(ctx):
    th = LongFlow(NS)
    th.start()
    ctx.threads.append(th)
    ctx.data["flow"] = th
    time.sleep(5)
    ctx.t.rec("flow.start", "PASS" if not th.failed else "FAIL", "long-lived TCP flow started with the egress pinned to the VIP")


def c_flow_check(ctx):
    th = ctx.data.get("flow")
    if not th:
        return
    ctx.t.rec("L.session", "PASS" if th.is_alive() and not th.failed else "FAIL",
              f"a TCP session through the pair survived the hard failover (conntrackd): {'alive, ' + str(th.sent) + ' echoes' if not th.failed else th.failed}")
    th.stop()


def d_kea_down(ctx):
    if ctx.node == "hosta":
        L.sh("systemctl stop kea-dhcp4")


def c_kea_ha(ctx):
    """Hot standby: the standby serves once max-unacked-clients (5) clients have waited longer than max-ack-delay (5 s),
    so several distinct clients keep asking, each reporting the seconds it has been waiting."""
    macs = [dhcpc.random_mac(200 + i) for i in range(7)]
    t0 = time.time()
    got = None
    while time.time() - t0 < 150 and not got:
        waited = int(time.time() - t0)
        for mac in macs:
            try:
                with L.in_ns(NS):
                    off = dhcpc.discover("ens19", mac, timeout=1.5, secs=min(waited, 60))
                    got = dhcpc.request("ens19", mac, offer=off, timeout=3)
                break
            except dhcpc.DhcpError:
                continue
    ctx.t.rec("L.kea-standby", "PASS" if got else "FAIL",
              f"with Kea stopped on the primary, {len(macs)} clients waiting: {'got ' + got.ip if got else 'nothing'} after "
              f"{time.time() - t0:.0f}s (hot standby, max-unacked-clients 5, max-ack-delay 5 s)")
    if got:
        with L.in_ns(NS):
            dhcpc.release(got)


def d_kea_up(ctx):
    if ctx.node == "hosta":
        L.sh("systemctl start kea-dhcp4")
        time.sleep(15)
    rc, out = ctx.dut.dmzctl(["dhcp", "status"])
    ctx.t.rec("L.kea-back", "PASS" if rc == 0 else "FAIL", f"dhcp status after the primary came back: {out[-160:]}")


def d_vip_extra(ctx):
    ctx.dut.edit(["addr", "add", "wan", "--vip", f"{SPARE}/24"], "vip-extra")
    # the apply restarts keepalived and the node is MASTER again after a few advertisements: the Ansible apply (130 s) always outlasted
    # that, dmzctl's own apply (4 s, dmzd) does not, so the block ends when the master holds the address (the probe follows the barrier)
    t0 = time.time()
    if "10.77.5.170" not in L.sh("ip -4 -o addr show")[1] and not wait_until(lambda: "10.77.5.170" in L.sh("ip -4 -o addr show")[1], 8):
        ctx.t.rec("vip-extra.held", "PASS", f"{ctx.node} is not the master: the address is held by the peer")     # the check is for the master only
        return
    held = wait_until(lambda: SPARE in L.sh("ip -4 -o addr show")[1], 30)
    # run 134: the master holds the address, cliw resolves it to the master's MAC and the pings are still lost: what reaches the master?
    L.sh(f"rm -f /tmp/vx.txt; (timeout 15 tcpdump -l -U -nn -e -i ens18 -c 30 'icmp or arp' > /tmp/vx.txt 2>&1 &); sleep 1", timeout=20)
    ctx.t.rec("vip-extra.held", "PASS" if held else "FAIL", f"{SPARE} on the master {ctx.node} after {time.time() - t0:.0f}s")
    if not held:
        for cmd in ("ip -4 -o addr show", "grep -n -B2 -A2 " + SPARE.split("/")[0] + " /etc/keepalived/keepalived.conf",
                    "systemctl is-active keepalived; journalctl -u keepalived --no-pager -n 20"):
            print(f"--- {cmd}\n" + L.sh(cmd, timeout=30)[1][-1800:], flush=True)


def wait_until(fn, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        if fn():
            return True
        time.sleep(1)
    return fn()


def w_vip_extra(ctx):
    t = ctx.t
    ok = L.ping_stats(SPARE, 3)[1] == 3
    t.rec("vip-extra.ping", "PASS" if ok else "FAIL", f"shared extra WAN address {SPARE} answers (held by the master)")
    if not ok:      # run 133: the master held the address (vip-extra.held) and the probe still got no answer
        for cmd in (f"ip neigh show {SPARE}", f"ping -n -c 3 -W 2 {SPARE}", f"ip neigh show {SPARE}; ip route get {SPARE}"):
            print(f"--- {cmd}\n" + L.sh(cmd, timeout=30)[1][-800:], flush=True)


def d_vip_extra_check(ctx):
    rc, out = ctx.dut.dmzctl(["ha", "status"])
    ctx.t.rec("vip-extra.status", "PASS" if SPARE in out else "FAIL", f"ha status lists {SPARE}")
    time.sleep(3)
    for cmd in ("tail -25 /tmp/vx.txt", "nft list chain inet dmz input | grep -n -i -E 'icmp|invalid|drop' | head -12", "ip -4 -o addr show ens18; ip rule; ip route show table all | head -20"):
        print(f"--- {cmd}\n" + L.sh(cmd, timeout=30)[1][-1800:], flush=True)
    ctx.dut.edit(["addr", "rm", "wan", f"{SPARE}/24"], "vip-extra.rm")


def d_inspect(ctx):
    t, d = ctx.t, ctx.dut
    for args in (["status"], ["ha", "status"], ["fw", "show"], ["conn", "list"], ["dhcp", "status"]):
        rc, out = d.dmzctl(args)
        t.rec("M." + "-".join(args), "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:100] if out else f"rc={rc}")
    rc, out = L.sh("conntrackd -C /etc/conntrackd/conntrackd.conf -s 2>&1 | head -30")
    ok = "cache internal" in out and "current active connections" in out
    t.rec("L.conntrackd-sync", "PASS" if ok else "FAIL", out[:300].replace("\n", " | "))
    if not ok:
        print("::group::conntrackd diagnostics", flush=True)
        for cmd in ("systemctl cat conntrackd --no-pager; systemctl show conntrackd -p ExecStart -p PrivateTmp -p ProtectSystem "
                    "-p RootDirectory -p MainPID",
                    "pid=$(systemctl show conntrackd -p MainPID --value); echo pid=$pid; tr '\\0' ' ' < /proc/$pid/cmdline; echo; "
                    "ls -l /proc/$pid/fd 2>&1 | head -20; readlink /proc/$pid/root /proc/$pid/ns/mnt /proc/self/ns/mnt",
                    "ss -xlp | head -30; ls -ld /run /var/run /var/lock; ls -l /run | head -40; ls -l /var/run/conntrackd* 2>&1",
                    "ss -apn 2>&1 | grep -i conntrackd | cut -c1-200",
                    "conntrackd -C /etc/conntrackd/conntrackd.conf -s 2>&1 | head -5",
                    # run a second copy under strace for a few seconds (the service is stopped meanwhile, then started again)
                    "systemctl stop conntrackd; rm -f /tmp/ct.strace; "
                    "timeout 6 strace -f -e trace=socket,bind,listen,unlink,chdir,openat,connect -o /tmp/ct.strace "
                    "/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf 2>&1 | head -8; "
                    "grep -E 'AF_UNIX|AF_NETLINK|bind|listen|\\.ctl|\\.lock|ENOENT|EACCES|EPERM' /tmp/ct.strace | head -40; "
                    "ls -l /var/run/conntrackd* 2>&1; systemctl start conntrackd",
                    "journalctl -u conntrackd --no-pager -n 12"):
            print(f"--- {cmd}\n" + L.sh(cmd, timeout=30)[1][-2500:], flush=True)
        print("::endgroup::", flush=True)
    rs = L.sh("nft list table inet dmz")[1]
    t.rec("L.vrrp-allowed", "PASS" if "vrrp" in rs or "ens20" in rs else "FAIL", "the HA link is trusted in the ruleset")


# ------------------------------------------------------------------ IPv6 with HA (docs/spec/ipv6.md)
BROKER_LOG = f"{L.STATE}/broker.log"
T6 = rigcfg.T6_TARGET
VIP6 = "2001:db8:6:2::1"
TUN = "he-ens18"


def w_v6_setup(ctx):
    """cliw: the broker's server end of the tunnel pointing at the WAN VIP, an address behind it, the update stub and a v6 web server."""
    t = ctx.t
    me = L.ip_of("cliw")
    L.sh("ip link del rigfix 2>/dev/null; rm -f " + BROKER_LOG)
    pem = L.broker_cert(me)                                   # the box needs https; the DUTs fetch the certificate from the coordinator
    if ctx.sy and pem:
        ctx.sy.put("broker-cert", pem)
    cmds = [f"ip tunnel add rigfix mode sit local {me} remote {VIP} ttl 255", f"ip addr add {rigcfg.T6_SERVER6}/64 dev rigfix nodad",
            "ip link set rigfix mtu 1480 up", f"ip -6 route replace {rigcfg.T6_LAN} via {rigcfg.T6_CLIENT.split('/')[0]} dev rigfix",
            f"ip -6 addr replace {T6}/128 dev lo nodad"]
    rc, out = L.sh(" && ".join(cmds))
    ok, o = L.systemd_run("rig-broker", f"python3 {L.STATE}/bin/broker_stub.py --bind {me} --port 8099 --user {rigcfg.T6_USER} "
                                        f"--key {rigcfg.T6_KEY} --log {BROKER_LOG} --tls-cert {L.BROKER_CERT} --tls-key {L.BROKER_KEY}", restart=True)
    ok2, o2 = L.systemd_run("rig-v6hold", f"python3 {L.STATE}/bin/v6hold.py --bind {T6} --port 9005", restart=True)
    t.rec("V6.cliw", "PASS" if rc == 0 and ok and ok2 else "FAIL", f"cliw: sit tunnel to the WAN VIP {VIP}, {T6} behind it, the broker stub, a TCP echo server on [{T6}]:9005: {out[-80:]}")


def d_v6_apply(ctx):
    t = ctx.t
    d = ctx.dut
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs(os.path.dirname(rigcfg.T6_SECRET_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
    with open(rigcfg.T6_SECRET_FILE, "w") as fh:
        fh.write(rigcfg.T6_KEY + "\n")
    os.chmod(rigcfg.T6_SECRET_FILE, 0o600)
    ok = L.trust_broker_cert(ctx.sy.get("broker-cert", timeout=120) if ctx.sy else None)
    t.rec("V6.trust", "PASS" if ok else "FAIL", "the box trusts the broker stub's certificate (system trust store)")
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    cfg = ctx.data["base"] = rigcfg.ha6(ctx.node, macs)
    rc, _ = d.apply(cfg, "v6.apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("V6.C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def v6_facts():
    """(tunnel up, shared v6 gateway held, radvd active) on this node."""
    rc, out = L.sh(f"ip -j link show {TUN}")
    try:
        up = "UP" in json.loads(out)[0].get("flags", [])
    except (ValueError, IndexError):
        up = False
    held = f"{VIP6}/64" in L.sh("ip -6 -o addr show dev ens19")[1]
    ra = L.sh("systemctl is-active radvd")[1].strip() == "active"
    return up, held, ra


def d_v6_state(ctx):
    """Who has what: the master has the tunnel up, the shared gateway address and radvd; the standby has none of them."""
    t = ctx.t
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    st = wait_state(ctx.dut, want, 60)
    time.sleep(3)
    up, held, ra = v6_facts()
    exp = want == "MASTER"
    t.rec("V6.state", "PASS" if st == want else "FAIL", f"{ctx.node} is {st} (want {want})")
    t.rec("V6.pieces", "PASS" if (up, held, ra) == (exp, exp, exp) else "FAIL",
          f"{ctx.node} ({want}): tunnel up={up}, shared v6 gateway held={held}, radvd active={ra} (want all {exp})")
    if exp:
        rc, out = L.sh(f"ping -6 -n -c3 -W2 {rigcfg.T6_SERVER6}", timeout=30)
        t.rec("V6.tunnel", "PASS" if rc == 0 else "FAIL", f"the master reaches the broker's end {rigcfg.T6_SERVER6} through the tunnel")
        t.rec("V6.local", "PASS" if "local %s" % VIP in L.sh(f"ip -d link show {TUN}")[1] else "FAIL", f"the tunnel's local address is the WAN VIP {VIP}")
    rc, out = L.sh("sysctl -n net.ipv6.ip_nonlocal_bind")
    t.rec("V6.nonlocal", "PASS" if out.strip() != "1" else "FAIL", "net.ipv6.ip_nonlocal_bind is not set (SR-017: nothing binds a VIP, the tunnel only needs it as its local address)")


def c_v6(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("v6.client.ns", c.setup_ns)
    L.sh("sysctl -qw net.ipv6.conf.ens19.disable_ipv6=0 && sysctl -qw net.ipv6.conf.ens19.accept_ra=2 && ip link set ens19 up", ns=NS)
    slaac = rt = None
    for _ in range(40):
        a = L.sh("ip -6 -o addr show dev ens19 scope global", ns=NS)[1]
        m = re.search(r"inet6 (2001:db8:6:2:[0-9a-f:]+)/64", a)
        r = L.sh("ip -6 route show default dev ens19", ns=NS)[1]
        if m and "via fe80::" in r:
            slaac, rt = m.group(1), r.strip()
            break
        time.sleep(1)
    t.rec("V6.ra", "PASS" if slaac else "FAIL", f"SLAAC address {slaac}, default route {rt} (router advertisements from the master's radvd)")
    t.run("V6.gw", lambda: (L.sh(f"ping -6 -n -c3 -W2 {VIP6}", ns=NS)[0] == 0, f"the shared gateway {VIP6} answers"))

    def dns6():
        for _ in range(3):                                              # the first recursive lookup after the RA settles can run into a cold cache
            st, fl, ans, rc, raw = L.dig(VIP6, "example.com", ns=NS)
            if st == "NOERROR" and ans:
                break
            time.sleep(3)
        return st == "NOERROR" and len(ans) > 0, f"example.com via [{VIP6}] -> {st}"

    t.run("V6.dns", dns6)
    t.run("V6.out", lambda: (L.sh(f"ping -6 -n -c3 -W2 {T6}", ns=NS)[0] == 0, f"ping6 {T6} behind the broker, through the master's tunnel"))
    ctx.data["slaac"] = slaac


def v6_round(ctx, start_fn=None, end_fn=None, label="V6.R"):
    """The failover timeline with IPv6: hosta hands over (soft, or hard with keepalived stopped), hostb must take the tunnel, the gateway address
    and radvd, and the client's pings to the address behind the broker must resume; then hosta takes everything back."""
    start_fn, end_fn = start_fn or soft_start, end_fn or soft_end
    t = ctx.t
    prober = None
    if ctx.node == "cli1":
        prober = L.Prober(lambda: "ok" if L.sh(f"ping -6 -n -c1 -W1 {T6}")[0] == 0 else None, 0.25, ns=NS)
        prober.start()
    t0 = time.time()
    if ctx.node == "hosta":
        time.sleep(10)
        start_fn(ctx)
        time.sleep(15)
        up, held, ra = v6_facts()
        t.rec(f"{label}.hosta-down", "PASS" if (up, held, ra) == (False, False, False) else "FAIL",
              f"hosta after the hand-over: tunnel up={up}, v6 gateway held={held}, radvd={ra} (want none)")
        end_fn(ctx)
        wait_state(ctx.dut, "MASTER", 40)
        time.sleep(5)
        up, held, ra = v6_facts()
        t.rec(f"{label}.preempt", "PASS" if ha_state(ctx.dut)[0] == "MASTER" and (up, held, ra) == (True, True, True) else "FAIL",
              f"hosta took everything back: tunnel up={up}, v6 gateway held={held}, radvd={ra}")
    elif ctx.node == "hostb":
        time.sleep(26)
        up, held, ra = v6_facts()
        t.rec(f"{label}.takeover", "PASS" if ha_state(ctx.dut)[0] == "MASTER" and (up, held, ra) == (True, True, True) else "FAIL",
              f"hostb while hosta is down: {ha_state(ctx.dut)[0]}, tunnel up={up}, v6 gateway held={held}, radvd={ra} (want MASTER and all True)")
        rc, out = L.sh(f"ping -6 -n -c3 -W2 {rigcfg.T6_SERVER6}", timeout=30)
        t.rec(f"{label}.tunnel-b", "PASS" if rc == 0 else "FAIL", "hostb reaches the broker's end through its own tunnel")
        time.sleep(max(0, 50 - (time.time() - t0)))
        wait_state(ctx.dut, "BACKUP", 30)
        time.sleep(3)
        up, held, ra = v6_facts()
        t.rec(f"{label}.back", "PASS" if (up, held, ra) == (False, False, False) else "FAIL", f"hostb after hosta preempted: tunnel up={up}, v6 gateway held={held}, radvd={ra} (want none)")
    time.sleep(max(0, 52 - (time.time() - t0)))
    if prober:
        prober.stop()
        prober.join(timeout=5)
        outs = prober.outages()
        worst = max((l for _, l in outs), default=0.0)
        t.rec(f"{label}.outage", "PASS" if worst < 10.0 and len(prober.records) > 100 else "FAIL",
              f"{len(prober.records)} v6 probes to {T6}, longest outage {worst:.1f}s (want < 10 s), gaps {[(round(s), round(l, 1)) for s, l in outs]}")


class LongFlow6(threading.Thread):
    """One TCP connection from cli1 to the echo server behind the broker, through the master's tunnel; it must outlive a hard failover."""

    def __init__(self, ns):
        super().__init__(daemon=True)
        self.ns, self.go, self.sent, self.failed, self.t0 = ns, True, 0, None, time.time()

    def run(self):
        import socket
        with L.in_ns(self.ns):
            try:
                s = socket.create_connection((T6, 9005), timeout=8)
                s.settimeout(8)
                s.recv(64)
                while self.go:
                    s.sendall(b"x\n")
                    if not s.recv(16):
                        raise OSError("closed")
                    self.sent += 1
                    time.sleep(1)
                s.close()
            except OSError as ex:
                self.failed = f"{time.time() - self.t0:.0f}s: {ex}"

    def stop(self):
        self.go = False


def c_v6_flow(ctx):
    th = LongFlow6(NS)
    th.start()
    ctx.threads.append(th)
    ctx.data["flow6"] = th
    time.sleep(6)
    ctx.t.rec("V6.flow.start", "PASS" if th.is_alive() and not th.failed and th.sent > 2 else "FAIL",
              f"an IPv6 TCP flow to [{T6}]:9005 through the master's tunnel: {th.sent} echoes, {th.failed or 'alive'}")


def d_v6_sync(ctx):
    """conntrackd: the standby holds the master's IPv6 flow (state sync works for IPv6, not just v4). From 2.1.43 to 2.1.90 conntrackd ran without
    an external cache (Q-HA-47 1B): the synced flow was in the standby's kernel table (run 1637); since 2.1.91 (Q-HA-59 A) it is in `conntrackd -e`.
    Both are read."""
    if ctx.node != "hostb":
        return
    end, seen, out = time.time() + 30, False, ""
    while time.time() < end and not seen:
        rc, out = L.sh("conntrack -L -f ipv6 2>/dev/null; conntrackd -C /etc/conntrackd/conntrackd.conf -e 2>/dev/null")
        seen = bool(re.search(rf"dst={re.escape(T6)}\b.*dport=9005", out))
        if not seen:
            time.sleep(2)
    ctx.t.rec("V6.sync", "PASS" if seen else "FAIL",
              f"the standby's kernel conntrack table has the master's IPv6 TCP flow to {T6}:9005" + ("" if seen else f": {out[-300:]!r}"))


def v6_round_hard(ctx):
    v6_round(ctx, hard_start, hard_end, "V6.H")


def c_v6_flow_check(ctx):
    th = ctx.data.get("flow6")
    if not th:
        return
    ctx.t.rec("V6.session", "PASS" if th.is_alive() and not th.failed else "FAIL",
              f"an IPv6 TCP session through the pair survived the soft and the hard failover: {'alive, ' + str(th.sent) + ' echoes' if not th.failed else th.failed}")
    th.stop()


def w_v6_log(ctx):
    try:
        with open(BROKER_LOG) as fh:
            reqs = [json.loads(x) for x in fh if x.strip()]
    except OSError:
        reqs = []
    good = [r for r in reqs if r["ok"] and r["user"] == rigcfg.T6_USER]
    # each node that became master told the broker: the apply on the master, then hostb's takeover and hosta's takeback, soft and hard
    ctx.t.rec("V6.broker", "PASS" if len(good) >= 5 and len(good) == len(reqs) else "FAIL",
              f"the broker stub saw {len(reqs)} update call(s), {len(good)} authenticated (want at least 5, all good: the first master, then two takeovers and two takebacks)")


# ------------------------------------------------------- the real HE tunnel under VRRP (opt-in: `he: on` in tests/rig/SUITE)
def he_on():
    return L.suite_opt("he", "off").lower() == "on"


def d_he_apply(ctx):
    if not he_on():
        ctx.t.skip("he", "`he: on` is not set in tests/rig/SUITE: the real Hurricane Electric tunnel is not tested under VRRP")
        return
    d = ctx.dut
    word, why = HS.judge(rigcfg.HE, True)
    if word != "PASS":
        ctx.t.rec("H.values", word, f"{ctx.node}: {why}")      # `he: on` with the placeholders: say so before the apply, not after a silent run
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    cfg = ctx.data["base"] = rigcfg.ha_he(ctx.node, macs)
    rc, _ = d.apply(cfg, "he.apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    ctx.t.rec("H.C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def d_he_state(ctx):
    if not he_on():
        return
    t, h = ctx.t, rigcfg.HE
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    st = wait_state(ctx.dut, want, 60)
    time.sleep(3)
    up, held, ra = v6_facts_he()
    exp = want == "MASTER"
    t.rec("H.state", "PASS" if st == want else "FAIL", f"{ctx.node} is {st} (want {want})")
    t.rec("H.pieces", "PASS" if (up, held, ra) == (exp, exp, exp) else "FAIL",
          f"{ctx.node} ({want}): tunnel up={up}, shared v6 gateway held={held}, radvd={ra} (want all {exp})")
    if exp:
        rc, out = L.sh(f"ping -6 -n -c4 -W3 {h['server_ipv6']}", timeout=40)
        t.rec("H.server", "PASS" if rc == 0 else "FAIL",
              f"HE's end {h['server_ipv6']} answers through the master's tunnel (local {VIP}: the perimeter maps protocol 41 to it)" if rc == 0 else
              f"no answer from HE's end: the perimeter must map IP protocol 41 from {h['server_ipv4']} to the VIP {VIP}; protocol 41 on the WAN for 10 s:\n"
              + L.sh("timeout 10 tcpdump -nn -i ens18 -c 6 'proto 41 or icmp' 2>&1", timeout=30)[1][-800:])


def v6_facts_he():
    rc, out = L.sh("ip -j link show he-ens18")
    try:
        up = "UP" in json.loads(out)[0].get("flags", [])
    except (ValueError, IndexError):
        up = False
    pre = rigcfg.HE["routed_64"].split("/")[0].rstrip(":")
    held = f"{pre}::1/64" in L.sh("ip -6 -o addr show dev ens19")[1]
    return up, held, L.sh("systemctl is-active radvd")[1].strip() == "active"


def c_he(ctx):
    if not he_on():
        return
    t, h = ctx.t, rigcfg.HE
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("he.client.ns", c.setup_ns)
    L.sh("sysctl -qw net.ipv6.conf.ens19.disable_ipv6=0 && sysctl -qw net.ipv6.conf.ens19.accept_ra=2 && ip link set ens19 up", ns=NS)
    pre = h["routed_64"].split("/")[0].rstrip(":")
    slaac = None
    for _ in range(60):
        a = L.sh("ip -6 -o addr show dev ens19 scope global", ns=NS)[1]
        m = re.search(rf"inet6 ({re.escape(pre)}:[0-9a-f:]+)/64", a)
        if m and "via fe80::" in L.sh("ip -6 route show default dev ens19", ns=NS)[1]:
            slaac = m.group(1)
            break
        time.sleep(1)
    t.rec("H.ra", "PASS" if slaac else "FAIL", f"SLAAC address {slaac} from the routed /64 {h['routed_64']} (radvd on the master)")
    # the fixed addresses of the hold window come first: a failed router advertisement must not also waste the window
    L.sh(f"ip -6 addr add {rigcfg.he_host('50')}/64 dev ens19 nodad; ip -6 addr add {rigcfg.he_host('beef')}/64 dev ens19 nodad", ns=NS)
    if not slaac:
        return
    gw = f"{pre}::1"
    t.run("H.gw", lambda: (L.sh(f"ping -6 -n -c3 -W2 {gw}", ns=NS)[0] == 0, f"the shared gateway {gw} answers"))
    t.run("H.ping", lambda: (L.sh("ping -6 -n -c3 -W3 2001:4860:4860::8888", ns=NS, timeout=30)[0] == 0, "ping6 Google over the master's HE tunnel"))
    rc, out = L.sh("curl -6 -s -m 20 https://ipv6.icanhazip.com", ns=NS, timeout=40)
    own = {slaac, rigcfg.he_host("50"), rigcfg.he_host("beef")}
    t.rec("H.address", "PASS" if out.strip() in own else "FAIL", f"the internet sees {out.strip()!r}; cli1's own routed addresses are {sorted(own)} (no NAT66)")
    rc, out = L.sh("curl -6 -s -m 20 -o /dev/null -w '%{http_code}' https://www.google.com/", ns=NS, timeout=40)
    t.rec("H.https", "PASS" if out.strip().startswith(("2", "3")) else "FAIL", f"https over IPv6 to www.google.com: HTTP {out.strip()}")


def d_he_dns(ctx):
    """Run 72: a cold AAAA lookup for ipv6.google.com through the box timed out three times while the tunnel and https worked. Capture what the resolver says,
    from the box itself, so the DNS review has data (hosta only: the master)."""
    if not he_on() or ctx.node != "hosta":
        return
    out = []
    for title, cmd in (("local resolver, AAAA", "dig +time=8 +tries=1 +dnssec @127.0.0.1 ipv6.google.com AAAA | head -30"),
                       ("HE's anycast resolver over IPv6", f"dig +time=5 +tries=1 @{rigcfg.HE['anycast_resolver_v6']} ipv6.google.com AAAA | head -20"),
                       ("local resolver, A (control)", "dig +time=8 +tries=1 @127.0.0.1 example.com A | head -12"),
                       ("resolver log", "journalctl -u knot-resolver --no-pager -n 30"),
                       ("resolver listen/ports", "ss -lupn | grep -E ':53 ' | head")):
        out.append(f"--- {title}\n" + L.sh(cmd, timeout=60)[1][-1800:])
    print("::group::DNS diagnostics (real HE tunnel)\n" + "\n".join(out) + "\n::endgroup::", flush=True)
    ctx.t.rec("H.dns-diag", "PASS", "resolver diagnostics are in the log (info)")


def he_round(ctx):
    """A soft failover with the real tunnel: hostb must end the tunnel (the same VIP, the same perimeter mapping), the internet must keep working
    for cli1 (outage measured), and hosta takes it back."""
    if not he_on():
        return
    t = ctx.t
    prober = None
    if ctx.node == "cli1":
        prober = L.Prober(lambda: "ok" if L.sh("ping -6 -n -c1 -W1 2001:4860:4860::8888")[0] == 0 else None, 0.25, ns=NS)
        prober.start()
    t0 = time.time()
    if ctx.node == "hosta":
        time.sleep(10)
        soft_start(ctx)
        time.sleep(15)
        up, held, ra = v6_facts_he()
        t.rec("H.R.hosta-down", "PASS" if (up, held, ra) == (False, False, False) else "FAIL", f"hosta after the hand-over: tunnel up={up}, gateway held={held}, radvd={ra} (want none)")
        soft_end(ctx)
        wait_state(ctx.dut, "MASTER", 40)
        time.sleep(8)
        up, held, ra = v6_facts_he()
        rc, out = L.sh(f"ping -6 -n -c3 -W3 {rigcfg.HE['server_ipv6']}", timeout=30)
        t.rec("H.R.preempt", "PASS" if (up, held, ra) == (True, True, True) and rc == 0 else "FAIL",
              f"hosta took the tunnel back: up={up}, gateway held={held}, radvd={ra}, HE's end answers={rc == 0}")
    elif ctx.node == "hostb":
        time.sleep(26)
        up, held, ra = v6_facts_he()
        rc, out = L.sh(f"ping -6 -n -c3 -W3 {rigcfg.HE['server_ipv6']}", timeout=30)
        t.rec("H.R.takeover", "PASS" if ha_state(ctx.dut)[0] == "MASTER" and (up, held, ra) == (True, True, True) and rc == 0 else "FAIL",
              f"hostb while hosta is down: {ha_state(ctx.dut)[0]}, tunnel up={up}, gateway held={held}, radvd={ra}, HE's end answers through hostb's tunnel={rc == 0}")
        time.sleep(max(0, 50 - (time.time() - t0)))
        wait_state(ctx.dut, "BACKUP", 30)
    time.sleep(max(0, 52 - (time.time() - t0)))
    if prober:
        prober.stop()
        prober.join(timeout=5)
        outs = prober.outages()
        worst = max((l for _, l in outs), default=0.0)
        t.rec("H.R.outage", "PASS" if worst < 15.0 and len(prober.records) > 100 else "FAIL",
              f"{len(prober.records)} probes to Google over IPv6, longest outage {worst:.1f}s (want < 15 s), gaps {[(round(s), round(l, 1)) for s, l in outs]}")


def b_he_hold(ctx):
    secs = L.suite_opt("he-hold", 0)
    if not he_on() or secs <= 0:
        return
    h = rigcfg.HE
    if ctx.node == "cli1":
        print(f"##[group]HOLD {secs}s: ping from outside\ncli1 has {rigcfg.he_host('50')} (ICMP pinhole: it must answer) and {rigcfg.he_host('beef')} "
              f"(no pinhole: it must stay silent), in {h['routed_64']}, behind the HA pair. Ends in {secs}s.\n##[endgroup]", flush=True)
        ctx.t.rec("H.hold", "PASS", f"cli1 reachable for {secs}s at {rigcfg.he_host('50')}, silent at {rigcfg.he_host('beef')}")
    time.sleep(secs)


def d_he_inbound(ctx):
    if not he_on() or L.suite_opt("he-hold", 0) <= 0 or ctx.node != "hosta":
        return
    rules = L.sh("nft list chain inet dmz forward")[1]
    m = re.search(rf"ip6 daddr {re.escape(rigcfg.he_host('50'))} .*?counter packets (\d+)", rules)
    n = int(m.group(1)) if m else -1
    ctx.t.rec("H.inbound", "PASS" if n > 0 else "FAIL", f"the pinhole rule for {rigcfg.he_host('50')} on the master counted {n} new inbound flow(s) from outside (later packets of a flow are accepted earlier as established)")

# ------------------------------------------------------------------ N: DNS on the HA pair (docs/DNS-DESIGN.md)
DOM = "iso1.test"
NHOST, NHOST4 = f"nhost.{DOM}", "192.0.2.91"


def nq(name, qtype="A"):
    st, fl, ans, rc, raw = L.dig(LAN, name, qtype, ns=NS)
    return st, sorted(a[-1] for a in ans)


def d_n_set(ctx):
    """N1 (HA): the same dns section on both nodes, applied with the role: dnsdist on both, Knot loopback only, no nonlocal bind."""
    t, d = ctx.t, ctx.dut

    def f(c):
        c["lan"]["dns"]["register_leases"] = True
        c["dns"] = {"overrides": {"hosts": [{"name": NHOST, "address": NHOST4}], "zones": [{"zone": "ads.test", "action": "nxdomain"}]}}

    if d.mutate("N1", f, tags="dns,dhcp") is None:
        return
    pid = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    ctx.data["dd_pid"] = pid
    t.rec("N1.active", "PASS" if L.sh(["systemctl", "is-active", "dnsdist"])[1] == "active" else "FAIL", f"dnsdist is active on {ctx.node} (pid {pid}), standby or not")
    rc, out = L.sh("ss -H -lunp 'sport = :53'")
    t.rec("N1.wildcard", "PASS" if "0.0.0.0:53" in out and "dnsdist" in out else "FAIL", f"dnsdist listens on the wildcard on {ctx.node}: {out.strip()[:140]!r}")
    t.rec("N1.no-nonlocal", "PASS" if L.sh("sysctl -n net.ipv4.ip_nonlocal_bind")[1].strip() == "0" else "FAIL", "net.ipv4.ip_nonlocal_bind is 0")


def c_n_q1(ctx):
    t = ctx.t
    r = nq(NHOST)
    t.rec("N2.vip", "PASS" if r == ("NOERROR", [NHOST4]) else "FAIL", f"{NHOST} through the LAN VIP {LAN} -> {r} (the reply must come from the VIP: dig drops one that does not)")
    r = nq("x.ads.test")
    t.rec("N2.block", "PASS" if r[0] == "NXDOMAIN" else "FAIL", f"x.ads.test -> {r}")
    # run 175: a cold resolver right after n-set timed out once; the answer is the point, not the first attempt
    r = L.eventually(lambda: (lambda x: (x[0] == "NOERROR", x))(nq("example.com")), 20, 5)[1]
    t.rec("N2.public", "PASS" if r[0] == "NOERROR" else "FAIL", f"example.com -> {r}")
    with L.in_ns(NS):
        # The apply of block n-set adds the lease-names hook (register_leases, dmzd 1.24.0), so Kea restarts and, in HA, waits to reach hot-standby
        # again before it serves: stage 1 of the 2026-11 campaign (run 135) saw no reply within 8 s. Retry for up to about 45 s (Q-DNS-5).
        mac, err = dhcpc.random_mac(5151), None
        for _ in range(5):
            try:
                ls = dhcpc.discover_request("ens19", mac, hostname="najlease", timeout=8)
                ctx.data["nlease"] = ls
                t.rec("N3.lease", "PASS", f"client 'najlease' holds {ls.ip} from the HA pair")
                return
            except dhcpc.DhcpError as ex:
                err = ex
                time.sleep(1)
        t.rec("N3.lease", "FAIL", str(err))


def d_n_sync(ctx):
    """N3 (HA): each node publishes the names of the leases ITS Kea knows: the standby has them through Kea's HA, so both tables are complete."""
    t, d = ctx.t, ctx.dut
    time.sleep(3)
    rc, out = d.dmzctl(["dns", "leases", "--sync"])
    t.rec("N3.sync", "PASS" if rc == 0 and f"najlease.{DOM}" in out and "reloaded" in out else "FAIL", f"{ctx.node}: dns leases --sync rc={rc}: {out[-260:]}")


def c_n_lease_q(ctx):
    t = ctx.t
    ls = ctx.data.get("nlease")
    if ls is None:
        t.skip("N3.name", "no lease")
        return
    r = nq(f"najlease.{DOM}")
    t.rec("N3.name", "PASS" if r == ("NOERROR", [ls.ip]) else "FAIL", f"najlease.{DOM} through the VIP -> {r} (lease {ls.ip})")


def d_n_fail(ctx):
    """N4 (HA): a soft failover; the new master answers from its own table."""
    t = ctx.t
    if ctx.node == "hosta":
        ctx.dut.dmzctl(["ha", "failover", "--wait", "20"])
        time.sleep(5)
    else:
        st = wait_state(ctx.dut, "MASTER", 45)
        t.rec("N4.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st}")


def c_n_q2(ctx):
    t = ctx.t
    time.sleep(3)
    for name, want in ((NHOST, [NHOST4]), (f"najlease.{DOM}", [ctx.data["nlease"].ip] if ctx.data.get("nlease") else None)):
        if want is None:
            continue
        r = nq(name)
        t.rec(f"N4.{name.split('.')[0]}", "PASS" if r == ("NOERROR", want) else "FAIL", f"after the failover {name} -> {r} (the standby's own table)")
    r = nq("example.com")
    t.rec("N4.public", "PASS" if r[0] == "NOERROR" else "FAIL", f"example.com after the failover -> {r}")


def d_n_live(ctx):
    """N5 (HA): the same live override on both nodes."""
    t, d = ctx.t, ctx.dut
    pid0 = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    rc, out = d.dmzctl(["dns", "override", "host", "add", f"nlive.{DOM}", "192.0.2.92"])
    pid1 = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    t.rec("N5.add", "PASS" if rc == 0 and "reloaded" in out and pid0 == pid1 else "FAIL", f"{ctx.node}: override host add rc={rc}, dnsdist pid {pid0} -> {pid1}: {out[-120:]}")


def c_n_q3(ctx):
    t = ctx.t
    r = nq(f"nlive.{DOM}")
    t.rec("N5.query", "PASS" if r == ("NOERROR", ["192.0.2.92"]) else "FAIL", f"nlive.{DOM} on the new master -> {r}")


def d_n_back(ctx):
    t = ctx.t
    if ctx.node == "hosta":
        ctx.dut.dmzctl(["ha", "maintenance", "off"])
        st = wait_state(ctx.dut, "MASTER", 45)
        t.rec("N6.preempt", "PASS" if st == "MASTER" else "FAIL", f"hosta is {st} again")
    else:
        st = wait_state(ctx.dut, "BACKUP", 45)
        t.rec("N6.backup", "PASS" if st == "BACKUP" else "FAIL", f"hostb is {st} again")
    time.sleep(3)


def c_n_q4(ctx):
    t = ctx.t
    r = nq(f"nlive.{DOM}")
    t.rec("N6.query", "PASS" if r == ("NOERROR", ["192.0.2.92"]) else "FAIL", f"nlive.{DOM} back on the first master -> {r}")
    ls = ctx.data.get("nlease")
    if ls is not None:
        with L.in_ns(NS):
            try:
                dhcpc.release(ls)
            except (OSError, dhcpc.DhcpError):
                pass


def d_n_restore(ctx):
    ctx.dut.apply(ctx.data["base"], "N.restore", tags="dns,dhcp")



def blocks():
    B = []
    B.append(Block("apply", {"dut": b_apply, "wan": w_prep}, timeout=1500))
    B.append(Block("haup", {"dut": d_haup}, timeout=300))
    B.append(Block("clients", {"client": c_clients}, timeout=300))
    B.append(Block("vip", {"wan": w_vip, "client": c_obs}, timeout=300))
    B.append(Block("round1-soft", {"dut": r1, "wan": r1, "client": r1}, timeout=300))
    B.append(Block("pin-set", {"dut": d_pin}, timeout=900))
    B.append(Block("pin-flow", {"client": c_flow}))
    B.append(Block("round2-hard", {"dut": r2, "wan": r2, "client": r2}, timeout=300))
    B.append(Block("flow-check", {"client": c_flow_check}))
    B.append(Block("kea-down", {"dut": d_kea_down}))
    B.append(Block("kea-ha", {"client": c_kea_ha}, timeout=300))
    B.append(Block("kea-up", {"dut": d_kea_up}, timeout=120))
    B.append(Block("n-set", {"dut": d_n_set}, timeout=900))
    B.append(Block("n-q1", {"client": c_n_q1}, timeout=180))
    B.append(Block("n-sync", {"dut": d_n_sync}, timeout=120))
    B.append(Block("n-lease-q", {"client": c_n_lease_q}, timeout=120))
    B.append(Block("n-fail", {"dut": d_n_fail}, timeout=300))
    B.append(Block("n-q2", {"client": c_n_q2}, timeout=180))
    B.append(Block("n-live", {"dut": d_n_live}, timeout=180))
    B.append(Block("n-q3", {"client": c_n_q3}, timeout=120))
    B.append(Block("n-back", {"dut": d_n_back}, timeout=300))
    B.append(Block("n-q4", {"client": c_n_q4}, timeout=120))
    B.append(Block("n-restore", {"dut": d_n_restore}, timeout=900))
    B.append(Block("vip-extra-set", {"dut": d_vip_extra}, timeout=900))
    B.append(Block("vip-extra-probe", {"wan": w_vip_extra, "dut": d_vip_extra_check}, timeout=900))
    B.append(Block("inspect", {"dut": d_inspect}, timeout=300))
    # IPv6 with HA: the same pair, then the tunnel, the shared gateway address and radvd follow VRRP
    B.append(Block("v6-wan", {"wan": w_v6_setup}, timeout=300))
    B.append(Block("v6-apply", {"dut": d_v6_apply}, timeout=1500))
    B.append(Block("v6-state", {"dut": d_v6_state}, timeout=300))
    B.append(Block("v6-client", {"client": c_v6}, timeout=300))
    B.append(Block("v6-round", {"dut": v6_round, "wan": v6_round, "client": v6_round}, timeout=300))
    B.append(Block("v6-flow", {"client": c_v6_flow}, timeout=120))
    B.append(Block("v6-sync", {"dut": d_v6_sync}, timeout=120))
    B.append(Block("v6-round-hard", {"dut": v6_round_hard, "wan": v6_round_hard, "client": v6_round_hard}, timeout=300))
    B.append(Block("v6-flow-check", {"client": c_v6_flow_check}, timeout=120))
    B.append(Block("v6-log", {"wan": w_v6_log}, timeout=120))
    # the real Hurricane Electric tunnel under VRRP (opt-in)
    B.append(Block("he-apply", {"dut": d_he_apply}, timeout=1500))
    B.append(Block("he-state", {"dut": d_he_state}, timeout=300))
    B.append(Block("he-client", {"client": c_he}, timeout=300))
    B.append(Block("he-dns", {"dut": d_he_dns}, timeout=300))
    B.append(Block("he-round", {"dut": he_round, "client": he_round}, timeout=300))
    B.append(Block("he-hold", {"dut": b_he_hold, "client": b_he_hold}, timeout=L.suite_opt("he-hold", 0) + 300))
    B.append(Block("he-inbound", {"dut": d_he_inbound}, timeout=300))
    return B
