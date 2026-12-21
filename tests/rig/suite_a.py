#!/usr/bin/env python3
"""Phase A: Rig A. hosta (isonet1, client cli1) and hostc (isonet2, client cli2) are firewalls; cliw is the
"internet" (web, tcp echo, udp echo, iperf3, ssh) and the WAN-side prober.

Covers TEST-PLAN C, D, E, F, G, H, I, M, P: lifecycle, network, firewall behaviour, NAT, port forwards, SNAT
pin, secondary WAN and LAN addresses, DHCP, DNS, logging, `dmzctl` smoke, performance. Ids are `A.<id>`.
"""
import copy
import ipaddress
import json
import os
import re
import shutil
import tarfile
import threading
import time

import dhcpc
import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "cli1": "hosta", "hostc": "cli2", "cli2": "hostc"}
INFO = {
    "hosta": {"lan": "192.168.17.1", "net": "192.168.17", "domain": "iso1.test", "client": "cli1",
              "res": "192.168.17.50", "spare": L.SPARES[0]},
    "hostc": {"lan": "192.168.88.1", "net": "192.168.88", "domain": "iso2.test", "client": "cli2",
              "res": "192.168.88.50", "spare": L.SPARES[1]},
}
NS = L.NETNS
WEB = L.COORD_HOST
SMOKE = [["status"], ["conn", "list"], ["conn", "top"], ["conn", "stats"], ["conn", "drops"], ["dns", "history"],
         ["dns", "top"], ["dns", "stats"], ["dhcp", "status"], ["dhcp", "leases"], ["dhcp", "history"],
         ["addr", "list"], ["fw", "show"], ["fw", "counters"], ["fw", "forward", "list"], ["fw", "snat", "list"],
         ["monitor", "status"]]
HELP = [["-h"], ["status", "-h"], ["conn", "-h"], ["dns", "-h"], ["dhcp", "-h"], ["addr", "-h"], ["fw", "-h"],
        ["fw", "forward", "-h"], ["fw", "snat", "-h"], ["monitor", "-h"], ["vpn", "-h"], ["ha", "-h"],
        ["conn", "kill", "-h"], ["dhcp", "reserve", "-h"], ["apply", "-h"], ["validate", "-h"]]


def dut_of(ctx):
    return ctx.node if ctx.node.startswith("host") else ctx.partner


def info(ctx):
    return INFO[dut_of(ctx)]


def wan(node):
    return L.ip_of(node)


def jfield(d, k):
    return (d or {}).get(k)


# ------------------------------------------------------------ long-lived flow
class LongFlow(threading.Thread):
    """F10: one TCP connection through the NAT that must not break while the firewall is reconfigured."""

    def __init__(self, ns):
        super().__init__(daemon=True)
        self.ns, self.go, self.sent, self.failed, self.t0 = ns, True, 0, None, time.time()

    def run(self):
        import socket
        with L.in_ns(self.ns):
            try:
                s = socket.create_connection((WEB, 9002), timeout=8)
                s.settimeout(8)
                s.recv(256)
                while self.go:
                    s.sendall(b"x\n")
                    if not s.recv(16):
                        raise OSError("closed")
                    self.sent += 1
                    time.sleep(2)
                s.close()
            except OSError as ex:
                self.failed = f"{time.time() - self.t0:.0f}s: {ex}"

    def stop(self):
        self.go = False


# ============================================================ block functions
def b_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19")}
    cfg = ctx.data["base"] = rigcfg.base(ctx.node, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
          f"second apply rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s")
    if m and m.group(1) != "0":
        L.print_changes(out)


def w_prep(ctx):
    ctx.t.run("svc.cliw", lambda: (L.http_json(WEB, 8081) is not None and L.udp_echo(WEB, 9001) is not None,
                                   "cliw http/8081 and udp/9001 answer"))
    rc, out = L.sh("ss -ltn 'sport = :22'")
    ctx.data["cliw_ssh"] = ":22" in out
    ctx.t.rec("svc.ssh", "PASS" if ctx.data["cliw_ssh"] else "SKIP",
              "sshd listens on cliw:22" if ctx.data["cliw_ssh"] else "no sshd on cliw: ssh banner tests skipped")


def b_clients(ctx):
    t, i = ctx.t, info(ctx)
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    with L.in_ns(NS):
        lease = dhcpc.discover_request("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
    c.lease = lease
    c.configure(lease)
    t.rec("H3", "PASS" if lease.ip == i["res"] else "FAIL",
          f"reserved MAC {rigcfg.RESERVED_MAC} got {lease.ip} (want {i['res']})")
    t.rec("H2", "PASS" if lease.router == [i["lan"]] and i["lan"] in lease.dns and lease.domain == i["domain"]
          else "FAIL", f"router={lease.router} dns={lease.dns} domain={lease.domain} (want {i['lan']}, {i['domain']})")
    ctx.data["res"] = lease.ip
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name {i['client']} "
                            f"--bind {lease.ip} --http 80 --tcp 9000 --udp 5353 --hold 9002", ns=NS)
    t.rec("svc.client", "PASS" if ok else "FAIL", f"web/tcp/udp service on {lease.ip}: http 80, udp 5353 {out[-120:]}")
    t.run("client.gw", lambda: (L.ping_stats(i["lan"], 3, ns=NS)[1] == 3, f"ping the firewall {i['lan']}"))
    t.run("client.nat", lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3, f"ping cliw {WEB} through the firewall"))
    ctx.data["svc_ok"] = ok


def b_dhcp(ctx):
    """H1, H4, H10 on the LAN client."""
    t, i, c = ctx.t, info(ctx), ctx.cli
    lo, hi = f"{i['net']}.100", f"{i['net']}.199"

    def inrange(ip):
        return int(ip.split(".")[-1]) in range(100, 200)

    with L.in_ns(NS):
        pool = dhcpc.discover_request("ens19", dhcpc.random_mac(1), hostname="pool1")
        t.rec("H1", "PASS" if inrange(pool.ip) else "FAIL", f"pool client got {pool.ip} (pool {lo}-{hi}, lease {pool.lease_time}s)")
        t.rec("H1.time", "PASS" if pool.lease_time == 600 else "FAIL", f"lease time {pool.lease_time} (want 600)")
        try:
            r = dhcpc.renew(pool)
            t.rec("H4", "PASS" if r.ip == pool.ip else "FAIL", f"renew kept {r.ip}")
        except dhcpc.DhcpError as ex:
            t.rec("H4", "FAIL", str(ex))
    ctx.data["pool"] = pool
    # keep this address on the NIC (a second source address for the SNAT pin test)
    c.configure(pool, default=False)
    # H10: exhaust the pool with fake MACs
    got, refused, leases = 0, 0, []
    with L.in_ns(NS):
        for n in range(2, 112):
            try:
                leases.append(dhcpc.discover_request("ens19", dhcpc.random_mac(n), timeout=2))
                got += 1
            except dhcpc.NoReply:
                refused += 1
            except dhcpc.DhcpError:
                refused += 1
            if refused >= 3:
                break
        t.rec("H10", "PASS" if 90 <= got <= 100 and refused >= 3 else "FAIL",
              f"{got} leases granted, then {refused} refusals (pool of 100 minus the ones already held)")
        for ls in leases:
            try:
                dhcpc.release(ls)
            except OSError:
                pass
    time.sleep(1)
    with L.in_ns(NS):
        try:
            again = dhcpc.discover_request("ens19", dhcpc.random_mac(300), timeout=4)
            t.rec("H10.recover", "PASS", f"after releasing the fake clients a new lease works ({again.ip})")
            dhcpc.release(again)
        except dhcpc.DhcpError as ex:
            t.rec("H10.recover", "FAIL", str(ex))


def b_dns(ctx):
    t, i = ctx.t, info(ctx)
    lan, dom = i["lan"], i["domain"]

    def i1():
        st, fl, ans, rc, raw = L.dig(lan, f"{rigcfg.CLIENT_NAME}.{dom}", ns=NS)
        ok = st == "NOERROR" and any(i["res"] in " ".join(a) for a in ans)
        return ok, f"{rigcfg.CLIENT_NAME}.{dom} -> {[a[-1] for a in ans]} ({st})"

    t.run("I1.a", i1)

    def i1b():
        rc, out = L.sh(f"dig +time=3 +tries=2 +short -x {i['res']} @{lan}", ns=NS)
        return rigcfg.CLIENT_NAME in out, f"PTR {i['res']} -> {out.strip()!r}"

    t.run("I1.ptr", i1b)

    def i2():
        st, fl, ans, rc, raw, took = L.dig_until(lan, "example.com", ns=NS)    # the first recursive query after a resolver start is cold
        return st == "NOERROR" and len(ans) > 0, f"example.com -> {st} {[a[-1] for a in ans][:3]} (after {took}s)"

    t.run("I2", i2)

    def i3a():
        # a cold validation of an internet zone can time out on the first query (run 490: TIMEOUT on cli2, SERVFAIL on cli1)
        st, fl, ans, rc, raw, took = L.dig_until(lan, "dnssec-failed.org", opts="+dnssec", ns=NS, ok=("SERVFAIL",))
        return st == "SERVFAIL", f"dnssec-failed.org -> {st} (want SERVFAIL, after {took}s)"

    t.run("I3.bad", i3a)

    def i3b():
        # one retry after 3 s: a cold validation of an internet zone can fail once (run 114: SERVFAIL on cli1, NOERROR+ad on cli2 seconds later)
        first = None
        for _ in range(2):
            st, fl, ans, rc, raw = L.dig(lan, "sigok.verteiltesysteme.net", opts="+dnssec", ns=NS)
            if st == "NOERROR" and "ad" in fl:
                break
            first = first or f"{st} {fl}"
            time.sleep(3)
        return st == "NOERROR" and "ad" in fl, (f"sigok.verteiltesysteme.net -> {st} flags {fl} (want NOERROR + ad)"
                                                + (f"; first try {first}, retried once" if first else ""))

    t.run("I3.good", i3b)

    def i8a():
        st, fl, ans, rc, raw = L.dig(lan, "example.com", opts="+tcp", ns=NS)
        return st == "NOERROR" and len(ans) > 0, f"tcp/53 example.com -> {st}"

    t.run("I8.tcp", i8a)

    def i8b():
        st, fl, ans, rc, raw = L.dig(lan, ".", "DNSKEY", opts="+dnssec +bufsize=512", ns=NS)
        return st == "NOERROR" and len(ans) > 0, f"large answer with a 512-byte UDP limit -> {st}, {len(ans)} records"

    t.run("I8.large", i8b)


def b_lanfw(ctx):
    """Client: E1, E2, E8, E9, E11, E12. cliw sniffs for the spoofed-source reply (E11)."""
    t = ctx.t
    if ctx.node == "cliw":
        def e11():
            others = " or ".join(f"src host {INFO[n]['lan']}" for n in INFO)
            rc, out = L.sh(f"timeout 45 tcpdump -n -i ens18 -c 1 'icmp and dst host 10.77.5.99 and ({others})' 2>&1",
                           timeout=60)
            seen = "1 packet captured" in out
            return not seen, "no reply to the spoofed WAN-subnet source leaked out" if not seen else f"LEAK: {out[-200:]}"

        t.run("E11", e11)
        return
    i = info(ctx)
    lan = i["lan"]

    def e1():
        st = L.tcp_probe(lan, 22, ns=NS)
        return st in ("open", "refused"), f"tcp/22 on the LAN address: {st} (not dropped)"

    t.run("E1", e1)
    t.run("E2", lambda: (L.ping_stats(lan, 3, ns=NS)[1] == 3, "ping the LAN address answered"))

    def e2b():
        sent, rcvd, out = L.nping(f"--icmp --icmp-type 13 -c 2 --delay 300ms {lan}", ns=NS)
        return rcvd == 0, f"ICMP timestamp request: {rcvd} replies (type 13 is not in the allowed list)"

    t.run("E2.types", e2b)

    def e8():
        sent, rcvd, out = L.nping(f"--tcp -p 22 --flags ack -c 3 --delay 300ms {lan}", ns=NS)
        return rcvd == 0, f"stray ACK to the box: {rcvd} answers (want 0, dropped as invalid)"

    t.run("E8", e8)

    def e9():
        t0 = time.time()
        L.nping(f"--udp -p 9999 -c 3 --delay 200ms {i['net']}.255", ns=NS)
        ctx.data["e9_t0"] = t0
        return True, "sent 3 UDP broadcasts"

    t.run("E9.send", e9)
    time.sleep(5)

    def e11s():
        L.nping(f"--icmp -c 3 --delay 300ms --source-ip 10.77.5.99 -e ens19 {lan}", ns=NS)
        return True, "sent 3 echo requests from a spoofed WAN-subnet source"

    t.run("E11.send", e11s)

    def e12():
        sent, rcvd = L.ping_stats(lan, 300, interval=0.01, ns=NS, wait=1)
        return 0 < rcvd < 130, f"ICMP flood: {rcvd}/{sent} answered (limit is about 10/s per source after a burst of 10)"

    t.run("E12", e12)


def b_nat(ctx):
    """F1 from the LAN client; start the long-lived flow (F10)."""
    t, i = ctx.t, info(ctx)
    wanip = wan(dut_of(ctx))

    def f1():
        j = L.http_json(WEB, 8081, ns=NS)
        return jfield(j, "client") == wanip, f"cliw http sees {jfield(j, 'client')} (want the firewall's WAN {wanip})"

    t.run("F1.http", f1)

    def f1u():
        r = L.udp_echo(WEB, 9001, ns=NS)
        return bool(r) and r.split()[1] == wanip, f"udp echo: {r!r}"

    t.run("F1.udp", f1u)

    def f1t():
        b = L.tcp_banner(WEB, 9000, ns=NS)
        return bool(b) and b.split()[-1] == wanip, f"tcp banner: {b!r}"

    t.run("F1.tcp", f1t)
    if ctx.data.get("cliw_ssh", True):
        def f1s():
            b = L.tcp_banner(WEB, 22, ns=NS)
            return (b or "").startswith("SSH-"), f"ssh banner from cliw: {b!r}"

        t.run("F1.ssh", f1s)
    th = LongFlow(NS)
    th.start()
    ctx.threads.append(th)
    ctx.data["flow"] = th
    t.rec("F10.start", "PASS", "long-lived TCP flow through the NAT started")


def b_wan(ctx):
    """cliw as the WAN peer of both firewalls: E1-E6, E10, F3-F5, H9, I4."""
    t = ctx.t
    for dn in ("hosta", "hostc"):
        w, client = wan(dn), INFO[dn]["client"]
        p = f"{dn}."
        t.run(p + "E1", lambda w=w: (L.ping_stats(w, 3)[1] == 3, f"WAN ping {w} answered"))
        t.run(p + "E2", lambda w=w: (L.tcp_probe(w, 22) == "open", "tcp/22 open (wan_to_local has ssh)"))

        def e2_rate(w=w):      # SR-015: new ssh connections from one WAN source are metered (10 a minute, burst 5)
            res = [L.tcp_probe(w, 22, timeout=1.0) for _ in range(12)]
            time.sleep(45)     # the bucket refills (one token every 6 s) before the tests that follow
            n = res.count("open")
            return 5 <= n <= 8 and "dropped" in res, f"12 quick ssh connections from one source: {n} open, {res.count('dropped')} dropped (burst 5)"

        t.run(p + "E2.rate", e2_rate)
        for port in (80, 443, 53, 3128, 5432):
            t.run(p + f"E3.{port}", lambda w=w, port=port: (L.tcp_probe(w, port) == "dropped",
                                                          f"tcp/{port} silently dropped"))
        t.run(p + "E5", lambda w=w: (L.nping(f"--udp -p 53 -c 2 --delay 500ms {w}")[1] == 0, "udp/53 gets no reply"))
        t.run(p + "I4", lambda w=w: (L.dig(w, "example.com", opts="+time=2 +tries=1")[0] == "TIMEOUT",
                                     "DNS query to the WAN address gets no answer"))

        def e6(w=w):
            try:
                dhcpc.discover(None, dhcpc.random_mac(), server_ip=w, timeout=3)
                return False, "the firewall answered a DHCP DISCOVER sent to its WAN address"
            except dhcpc.NoReply:
                return True, "no DHCP offer on the WAN side"

        t.run(p + "E6", e6)

        def f3(w=w, client=client):
            j = L.http_json(w, 8080)
            return jfield(j, "service") == client and jfield(j, "client") == L.COORD_HOST, \
                f"tcp/8080 -> {j} (want service {client}, source unchanged {L.COORD_HOST})"

        t.run(p + "F3", f3)

        def f4(w=w, client=client):
            r = L.udp_echo(w, 5353)
            return bool(r) and r.startswith(client + " " + L.COORD_HOST), f"udp/5353 -> {r!r}"

        t.run(p + "F4", f4)

        def e10(w=w, dn=dn):
            rc, out = L.sh(f"nmap -Pn -n -p- -T4 --min-rate 2500 --max-retries 1 --host-timeout 420s {w}", timeout=480)
            op = sorted(int(x) for x in re.findall(r"^(\d+)/tcp\s+open", out, re.M))
            return op == [22, 8080], f"full tcp scan: open={op} (want 22 and the forward 8080)"

        t.run(p + "E10.tcp", e10)

        def e10u(w=w):
            rc, out = L.sh(f"nmap -sU -Pn -n -p 53,67,68,123,161,5353,51820 --max-retries 1 {w}", timeout=240)
            op = sorted(int(x) for x in re.findall(r"^(\d+)/udp\s+open\s", out, re.M))
            return op == [5353], f"udp scan: open={op} (want only the forward 5353; the rest filtered)"

        t.run(p + "E10.udp", e10u)


def b_cross(ctx):
    """Client behind one firewall reaches the web service on the other client through both."""
    t = ctx.t
    other = "hostc" if dut_of(ctx) == "hosta" else "hosta"
    oc = INFO[other]["client"]
    mine = wan(dut_of(ctx))

    def x():
        j = L.http_json(wan(other), 8080, ns=NS)
        return jfield(j, "service") == oc and jfield(j, "client") == mine, \
            f"{ctx.node} -> {other} WAN:8080 -> {j} (want service {oc}, source {mine})"

    t.run("F3.cross", x)


def b_dns_history(ctx):
    """I5: the resolver's query history shows what the clients asked (a block of its own, right after the DNS probes)."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    sh = L.sh
    rc, out = d.dmzctl(["dns", "history", "-n", "200"])
    ok5 = rc == 0 and (i["res"] in out or "example.com" in out)
    t.rec("I5", "PASS" if ok5 else "FAIL", f"dns history: {out[-160:]}")
    if not ok5:
        print("::group::I5 diagnostics (query log)", flush=True)
        for title, cmd in (("units", "systemctl is-active knot-resolver systemd-journald@dmz-dns.service; "
                                     "systemctl status knot-resolver --no-pager -l | head -25"),
                           ("namespace journal", "journalctl --namespace=dmz-dns --no-pager -n 20"),
                           ("resolver journal", "journalctl -u knot-resolver --no-pager -n 40"),
                           ("config", "ls -l /etc/knot-resolver /etc/systemd/journald@dmz-dns.conf; head -30 /etc/knot-resolver/config.yaml; "
                                      "grep -n -i -A30 'lua' /etc/knot-resolver/config.yaml | head -60"),
                           ("control sockets", "ls -l /run/knot-resolver/control/ 2>&1"),
                           ("lua environment (via the control socket)",
                            "for s in /run/knot-resolver/control/*; do echo \"== $s\"; "
                            "for code in \"print(type(policy), type(kres), type(modules))\" "
                            "\"print(pcall(function() return require('ffi').C.kr_straddr end))\" "
                            "\"print(pcall(function() return policy.all end))\" "
                            "\"print(pcall(function() return kres.dname2str end))\"; do "
                            "echo \"$code\" | timeout 5 socat - UNIX-CONNECT:$s 2>&1 | head -3; done; done"),
                           ("a query now", f"dig +time=2 +tries=1 @{i['lan']} example.org A | head -3; sleep 2; "
                                           "journalctl --namespace=dmz-dns --no-pager -o cat -n 8")):
            print(f"--- {title}\n" + sh(cmd, timeout=60)[1][-2500:], flush=True)
        print("::endgroup::", flush=True)


def b_inspect(ctx):
    """DUT: ruleset, services, sysctls, counters, modules, dmzctl smoke."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    sh = L.sh
    rs = sh("nft list table inet dmz")[1]

    def pol(ch):
        import json
        rc, out = sh(f"nft -j list chain inet dmz {ch}")
        try:
            for it in json.loads(out)["nftables"]:
                if "chain" in it:
                    return it["chain"].get("policy")
        except ValueError:
            pass

    p = {c: pol(c) for c in ("input", "forward", "output")}
    t.rec("C3", "PASS" if p == {"input": "drop", "forward": "drop", "output": "accept"} else "FAIL", f"policies {p}")
    t.rec("C4", "PASS" if "chain drop_log" in rs else "FAIL", "drop_log chain present")
    t.rec("C5", "PASS" if re.search(r"tcp dport 22\b", rs) and "icmp" in rs else "FAIL", "ssh and icmp allowed on the WAN")
    t.rec("C6", "PASS" if f"dnat ip to {i['res']}:80" in rs and f"dnat ip to {i['res']}:5353" in rs else "FAIL",
          "port forwards present in the NAT chain")
    for u in ("kea-dhcp4", "knot-resolver"):
        st = sh(["systemctl", "is-active", u])[1]
        t.rec(f"D1.{u}", "PASS" if st == "active" else "FAIL", f"{u} is {st}")
    for key, want in (("net.ipv4.ip_forward", "1"), ("net.ipv6.conf.all.disable_ipv6", "1"),
                      ("net.ipv4.tcp_syncookies", "1"), ("net.ipv4.conf.all.accept_redirects", "0"),
                      ("net.ipv4.conf.all.rp_filter", "1")):
        v = sh(["sysctl", "-n", key])[1]
        t.rec(f"D6.{key.split('.')[-1]}", "PASS" if v == want else "FAIL", f"{key}={v} (want {want})")
    mods = sh("lsmod")[1]
    miss = [m for m in ("nf_conntrack", "nf_nat", "nft_log", "nfnetlink_log") if m not in mods]
    t.rec("D7", "PASS" if not miss else "FAIL", f"modules loaded; missing {miss}")
    st = sh("systemctl is-failed dmz-nic-tune.service")[1]
    t.rec("D8", "PASS" if st != "failed" else "FAIL", f"dmz-nic-tune.service is {st}")
    # D3: the default route survives a networkd reload
    sh("networkctl reload")
    time.sleep(3)
    gw, dev = L.default_route()
    ok, _ = L.reach_forgejo()
    t.rec("D3", "PASS" if gw == L.GATEWAY and ok else "FAIL", f"after networkctl reload: default via {gw} {dev}, CI reachable={ok}")
    # DNS rule
    import json
    rc, out = sh("resolvectl status")
    t.rec("D9.dns", "PASS" if "9.9.9.9" not in out and "1.1.1.1" not in out and "8.8.8.8" not in out else "FAIL",
          "internal DNS only on the DUT")
    # E9: broadcasts to the LAN are dropped without a dmz-drop line
    rc, out = sh(f"journalctl -k --no-pager --since '-40min' | grep 'dmz-drop' | grep -c 'DST={i['net']}.255'")
    n = int(out.strip() or 0) if out.strip().isdigit() else 0
    t.rec("E9", "PASS" if n == 0 else "FAIL", f"{n} dmz-drop lines for broadcasts to {i['net']}.255 (broadcasts are dropped before the log rule)")
    # G1/G3: drops are logged (cliw's scan and the clients' E-tests produced some)
    rc, out = sh("journalctl -k --no-pager --since '-30min' | grep -c 'dmz-drop:'")
    t.rec("G1", "PASS" if out.strip().isdigit() and int(out) > 0 else "FAIL", f"{out.strip()} dmz-drop lines in the kernel log")
    rc, out = d.dmzctl(["conn", "drops", "--src", L.COORD_HOST, "-n", "20"])
    t.rec("G3", "PASS" if rc == 0 and L.COORD_HOST in out else "FAIL", f"conn drops --src cliw: {out[-200:]}")
    rc, out = d.dmzctl(["fw", "counters"])
    nums = [int(ln.split(None, 3)[1]) for ln in out.splitlines()[1:] if len(ln.split(None, 3)) >= 3
            and ln.split(None, 3)[1].isdigit()]
    t.rec("G6", "PASS" if rc == 0 and len(nums) > 3 and nums == sorted(nums, reverse=True) and "drop" in out else "FAIL",
          f"fw counters busiest first: {nums[:8]}")
    # M: every status command exits 0, every help works
    for args in SMOKE:
        rc, out = d.dmzctl(args)
        t.rec("M." + "-".join(args), "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:120] if out else f"rc={rc}")
    bad = [a for a in HELP if d.dmzctl(a)[0] != 0]
    t.rec("M.help", "PASS" if not bad else "FAIL", f"--help for {len(HELP)} commands; failing: {bad}")
    # C5: an invalid config is refused before anything changes
    before = sh("nft -t list table inet dmz | md5sum")[1]      # -t: not the elements of the per-source meters, which change with every packet
    bad_cfg = "/var/lib/dmz-rig/bad.yml"
    with open(bad_cfg, "w") as fh:
        fh.write("hostname: x\nwan: {mode: gateway, address: 300.1.1.1/24}\nbogus: 1\n")
    rc, out = d.dmzctl(["-c", bad_cfg, "validate"])
    t.rec("C5.invalid", "PASS" if rc != 0 and sh("nft -t list table inet dmz | md5sum")[1] == before else "FAIL",
          f"validate refused the bad config (rc={rc}), running ruleset unchanged")
    # C7: a firewall-only apply leaves the other components alone
    kea0 = sh("systemctl show kea-dhcp4 -p ActiveEnterTimestampMonotonic")[1]
    rc, out, dt = d.ansible(tags="firewall")
    kea1 = sh("systemctl show kea-dhcp4 -p ActiveEnterTimestampMonotonic")[1]
    t.rec("C7", "PASS" if rc == 0 and kea0 == kea1 else "FAIL", f"apply --tags firewall rc={rc} in {dt:.0f}s; kea untouched={kea0 == kea1}")
    rc, out = d.dmzctl(["dns", "flush"])
    t.rec("I6", "PASS" if rc == 0 else "FAIL", f"dns flush: {out[-120:]}")
    rc, out = d.dmzctl(["dhcp", "leases"])
    t.rec("H4.leases", "PASS" if rc == 0 and i["res"] in out else "FAIL", f"dhcp leases list the reserved client: {out[-160:]}")
    rc, out = d.dmzctl(["dhcp", "history", "-n", "20"])
    t.rec("H6", "PASS" if rc == 0 and out else "FAIL", f"dhcp history: {out[-120:]}")
    # H5: release a pool lease from the firewall side; it is gone from the list afterwards
    rc, out = d.dmzctl(["dhcp", "leases", "--active"])
    pool = [ip for ip in re.findall(r"\b(%s\.1\d\d)\b" % re.escape(i["net"]), out)]
    if pool:
        rc, o2 = d.dmzctl(["dhcp", "release", pool[0]])
        rc3, o3 = d.dmzctl(["dhcp", "leases", "--ip", pool[0]])
        t.rec("H5", "PASS" if rc == 0 and pool[0] not in o3 else "FAIL", f"dhcp release {pool[0]}: {o2[-80:]}; still listed: {pool[0] in o3}")
    else:
        t.rec("H5", "FAIL", f"no pool lease to release in: {out[-200:]}")


def b_f13_dut(ctx):
    d = ctx.dut
    rs = L.sh("nft list table inet dmz")[1]
    ctx.data["f13_pre"] = L.nft_counter_packets(rs, "port forward tcp/8080")
    ctx.data["f13_pre_pre"] = [int(x) for x in re.findall(r"tcp dport 8080 counter packets (\d+)", rs)]


def b_f13_wan(ctx):
    n = 0
    for dn in ("hosta", "hostc"):
        for _ in range(5):
            if L.http_json(wan(dn), 8080):
                n += 1
    ctx.data["f13_sent"] = n


def b_f13_check(ctx):
    t = ctx.t
    rs = L.sh("nft list table inet dmz")[1]
    post = L.nft_counter_packets(rs, "port forward tcp/8080")
    pre = ctx.data.get("f13_pre")
    t.rec("F13", "PASS" if pre is not None and post is not None and post - pre == 5 else "FAIL",
          f"forward counter {pre} -> {post} after 5 connections (want +5)")


def b_g2_dut(ctx):
    """G2: a listener on nflog group 1 sees a dropped packet (the coordinator's probe: other hosts' drops are logged too, and the first one used to win the race, run 870)."""
    # no "host" filter: tcpdump cannot filter on an nflog interface (run 901, as x_nflog says); the first line from the coordinator ends it
    rc, out = L.sh(f"timeout 25 tcpdump -l -n -i nflog:1 2>/dev/null | grep -m 1 -E 'IP {re.escape(L.COORD_HOST)}[ .]'", timeout=40)
    ctx.t.rec("G2", "PASS" if re.search(rf"IP {re.escape(L.COORD_HOST)}[ .]", out) else "FAIL", f"nflog:1: {out[-200:] or 'no drop from the coordinator in 25 s'}")


def b_g2_wan(ctx):
    time.sleep(4)
    for dn in ("hosta", "hostc"):
        L.tcp_probe(wan(dn), 81, timeout=2)
        L.tcp_probe(wan(dn), 81, timeout=2)


def b_monitor(ctx):
    t, d = ctx.t, ctx.dut
    rc, out = d.dmzctl(["monitor", "on"])
    t.rec("G5.on", "PASS" if rc == 0 else "FAIL", out[-120:])
    rc, out = L.sh("sysctl -n net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_timestamp")
    t.rec("G5.state", "PASS" if out.split() == ["1", "1"] else "FAIL", f"conntrack acct/timestamp = {out.split()}")
    rc, out = d.dmzctl(["monitor", "off"])
    rc2, out2 = L.sh("sysctl -n net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_timestamp")
    t.rec("G5.off", "PASS" if rc == 0 and out2.split() == ["0", "0"] else "FAIL", f"after off: {out2.split()}")


def b_monitor_persist(ctx):
    """G5 (persist): `monitor on --persist` writes the config and survives an apply; `off --persist` undoes it."""
    t, d = ctx.t, ctx.dut
    rc, out = d.dmzctl(["monitor", "on", "--persist"])
    cfg = d.load()
    acct = L.sh("sysctl -n net.netfilter.nf_conntrack_acct")[1]
    t.rec("G5.persist-on", "PASS" if rc == 0 and cfg.get("monitor", {}).get("detail") is True and acct == "1" else "FAIL",
          f"rc={rc}, monitor.detail={cfg.get('monitor', {}).get('detail')}, conntrack acct={acct}")
    rc, out = d.dmzctl(["monitor", "off", "--persist"])
    cfg = d.load()
    acct = L.sh("sysctl -n net.netfilter.nf_conntrack_acct")[1]
    t.rec("G5.persist-off", "PASS" if rc == 0 and not cfg.get("monitor", {}).get("detail") and acct == "0" else "FAIL",
          f"rc={rc}, monitor.detail={cfg.get('monitor', {}).get('detail')}, conntrack acct={acct}")


def b_conn_kill(ctx):
    """M: `dmzctl conn kill` ends a tracked flow: the client's connection stops working."""
    import socket
    t, sy = ctx.t, ctx.sy
    if ctx.node == "cliw":
        return
    if ctx.node.startswith("host"):
        got = sy.get("ck-open", timeout=60)
        if not got:
            t.rec("M.conn-kill", "FAIL", "the client never opened its connection")
            return
        rc, out = ctx.dut.dmzctl(["conn", "kill", "--src", INFO[ctx.node]["res"], "--proto", "tcp", "--port", "9000"])
        t.rec("M.conn-kill", "PASS" if rc == 0 else "FAIL", out[-120:])
        sy.put("ck-killed", True)
        return
    with L.in_ns(NS):
        s = socket.create_connection((WEB, 9000), timeout=6)
        s.settimeout(6)
        s.recv(128)
        s.sendall(b"before\n")
        before = s.recv(64)
    sy_key = f"ck-open"
    sy.put(sy_key, True)
    if not sy.get("ck-killed", timeout=60):
        t.rec("M.conn-kill.client", "FAIL", "the firewall never killed the flow")
        return
    time.sleep(1)
    s.settimeout(4)
    try:
        s.sendall(b"after\n")
        after = s.recv(64)
    except OSError:
        after = b""
    s.close()
    t.rec("M.conn-kill.client", "PASS" if before == b"before\n" and not after else "FAIL",
          f"echo before the kill {before!r}; after the kill {after!r} (want nothing)")


def d_nflog_set(ctx):
    ctx.dut.mutate("G4", lambda c: c.setdefault("monitor", {}).update(nflog_rate=5), tags="firewall")


def x_nflog(ctx):
    """G4: with nflog_rate 5 a burst of 60 drops gives only a handful of nflog copies, and the counter stays exact."""
    t = ctx.t
    if ctx.node == "cliw":
        time.sleep(4)
        for dn in ("hosta", "hostc"):
            L.nping(f"--tcp -p 81 --flags syn -c 60 --rate 20 {wan(dn)}", timeout=30)
        return

    def drops():
        rs = L.sh("nft list chain inet dmz drop_log")[1]
        m = re.search(r"counter packets (\d+) bytes \d+ drop", rs)
        return int(m.group(1)) if m else None

    d0 = drops()
    # tcpdump cannot apply a filter on an nflog interface ("link-layer type filtering not implemented"): count in text
    rc, out = L.sh(r"timeout 16 tcpdump -l -n -i nflog:1 2>&1 | grep -c '\.81: '", timeout=40)
    copies = int(out.strip().splitlines()[-1]) if out.strip().splitlines() and out.strip().splitlines()[-1].isdigit() else 0
    d1 = drops()
    if d0 is None or d1 is None:
        print("drop_log chain:\n" + L.sh("nft list chain inet dmz drop_log")[1], flush=True)
    delta = (d1 or 0) - (d0 or 0)
    t.rec("G4", "PASS" if delta >= 60 and 1 <= copies <= 35 else "FAIL",
          f"60 SYNs dropped: counter +{delta} (exact, want >= 60), nflog copies {copies} (capped near rate*time+burst)")


def d_nflog_restore(ctx):
    ctx.dut.apply(ctx.data["base"], "G4.restore", tags="firewall")


def b_restart(ctx):
    """P4: restart the services; rules and services return, established flows keep going."""
    t = ctx.t
    for u in ("nftables", "kea-dhcp4", "knot-resolver"):
        rc, out = L.sh(f"systemctl restart {u}", timeout=90)
        time.sleep(3)
        st = L.sh(["systemctl", "is-active", u])[1]
        tab = "table inet dmz" in L.sh("nft list tables")[1]
        # nftables.service is a oneshot loader: inactive after it ran is normal, the table is what counts
        good = st == "active" if u != "nftables" else True
        t.rec(f"P4.{u}", "PASS" if rc == 0 and good and tab else "FAIL",
              f"restart rc={rc}, {u} {st}, table inet dmz loaded={tab}")
    rc, out = L.sh("nft -f /etc/nftables.conf 2>&1; nft list tables")
    t.rec("P4.reload", "PASS" if rc == 0 and "table inet dmz" in out else "FAIL", f"the role's reload (nft -f) keeps the table: {out[-100:]}")


def c_flow_alive(ctx):
    fl = ctx.data.get("flow")
    ctx.t.rec("P4.flow", "PASS" if fl and fl.is_alive() and not fl.failed else "FAIL",
              f"long-lived flow after the service restarts: {'alive' if fl and fl.is_alive() else fl and fl.failed}")


# ------------------------------------------------------------ mutations
def mut(name, set_fn=None, client_fn=None, wan_fn=None, dut_fn=None, timeout=900):
    """A DUT change (set), then the clients probe (probe), then the DUT looks at its logs and state (check)."""
    out = [Block(name + "-set", {"dut": set_fn} if set_fn else {}, timeout=timeout)]
    probes = {k: v for k, v in (("client", client_fn), ("wan", wan_fn)) if v}
    if probes:
        out.append(Block(name + "-probe", probes))
    if dut_fn:
        out.append(Block(name + "-check", {"dut": dut_fn}))
    return out


def d_forwards_add(ctx):
    i, d = INFO[ctx.node], ctx.dut
    d.edit(["fw", "forward", "add", "--proto", "tcp", "--port", "8443", "--to", i["res"], "--to-port", "80"], "F5")
    d.edit(["fw", "forward", "add", "--proto", "tcp", "--port", "8444", "--to", i["res"], "--to-port", "80",
            "--wan-ip", wan(ctx.node)], "F6")


def w_forwards_open(ctx):
    for dn in ("hosta", "hostc"):
        c = INFO[dn]["client"]
        j = L.http_json(wan(dn), 8443)
        ctx.t.rec(f"{dn}.F5", "PASS" if jfield(j, "service") == c else "FAIL", f"tcp/8443 -> port 80 on {c}: {j}")
        j = L.http_json(wan(dn), 8444)
        ctx.t.rec(f"{dn}.F6", "PASS" if jfield(j, "service") == c else "FAIL", f"tcp/8444 bound to {wan(dn)}: {j}")


def d_forwards_rm(ctx):
    d = ctx.dut
    d.edit(["fw", "forward", "rm", "--proto", "tcp", "--port", "8443"], "F11")
    d.edit(["fw", "forward", "rm", "--proto", "tcp", "--port", "8444", "--wan-ip", wan(ctx.node)], "F11b")


def w_forwards_closed(ctx):
    for dn in ("hosta", "hostc"):
        for port in (8443, 8444):
            ctx.t.rec(f"{dn}.F11.{port}", "PASS" if L.tcp_probe(wan(dn), port) == "dropped" else "FAIL",
                      f"tcp/{port} closed again after the forward was removed")
        j = L.http_json(wan(dn), 8080)
        ctx.t.rec(f"{dn}.F11.kept", "PASS" if j else "FAIL", "the other forward (8080) still works")


def d_alias(ctx):
    i, d = INFO[ctx.node], ctx.dut
    d.edit(["addr", "add", "wan", f"{i['spare']}/24"], "F7.addr")
    d.edit(["fw", "forward", "add", "--proto", "tcp", "--port", "8450", "--to", i["res"], "--to-port", "80",
            "--wan-ip", i["spare"]], "F7.fwd")


def w_alias(ctx):
    for dn in ("hosta", "hostc"):
        sp, c = INFO[dn]["spare"], INFO[dn]["client"]
        # run 172: hosta's spare address answered 9 s after the edit (hostc at once): wait for it, do not sample once
        ctx.t.run(f"{dn}.F7.ping", lambda sp=sp: L.eventually(lambda: (L.ping_stats(sp, 3)[1] == 3, f"secondary WAN address {sp} answers ping"), 30))
        j = L.eventually(lambda: L.http_json(sp, 8450), 16)
        ctx.t.rec(f"{dn}.F7.bound", "PASS" if jfield(j, "service") == c else "FAIL", f"forward bound to {sp}: {j}")
        ctx.t.rec(f"{dn}.F7.other", "PASS" if L.tcp_probe(wan(dn), 8450) == "dropped" else "FAIL",
                  f"the same port on the primary WAN address {wan(dn)} stays closed")
        j = L.http_json(sp, 8080)
        ctx.t.rec(f"{dn}.F7.unbound", "PASS" if jfield(j, "service") == c else "FAIL", f"unbound forward 8080 also on {sp}: {j}")


def d_snat(ctx):
    i, d = INFO[ctx.node], ctx.dut
    d.edit(["fw", "snat", "add", "--from", i["res"], "--wan-ip", i["spare"]], "F8")


def c_snat(ctx):
    i = info(ctx)
    t = ctx.t
    j = L.http_json(WEB, 8081, ns=NS, src=i["res"])
    t.rec("F8.pinned", "PASS" if jfield(j, "client") == i["spare"] else "FAIL",
          f"pinned host {i['res']} is seen as {jfield(j, 'client')} (want {i['spare']})")
    pool = ctx.data.get("pool")
    if pool:
        j = L.http_json(WEB, 8081, ns=NS, src=pool.ip)
        t.rec("F8.others", "PASS" if jfield(j, "client") == wan(dut_of(ctx)) else "FAIL",
              f"unpinned host {pool.ip} is seen as {jfield(j, 'client')} (want {wan(dut_of(ctx))})")


def d_snat_rm(ctx):
    i, d = INFO[ctx.node], ctx.dut
    d.edit(["fw", "snat", "rm", "--from", i["res"]], "F8.rm")
    d.edit(["fw", "forward", "rm", "--proto", "tcp", "--port", "8450", "--wan-ip", i["spare"]], "F7.fwd-rm")
    d.edit(["addr", "rm", "wan", f"{i['spare']}/24"], "F7.addr-rm")


def c_snat_rm(ctx):
    i = info(ctx)
    j = L.http_json(WEB, 8081, ns=NS, src=i["res"])
    ctx.t.rec("F8.rm", "PASS" if jfield(j, "client") == wan(dut_of(ctx)) else "FAIL",
              f"after removing the pin {i['res']} is seen as {jfield(j, 'client')}")


def w_alias_gone(ctx):
    for dn in ("hosta", "hostc"):
        sp = INFO[dn]["spare"]
        ctx.t.rec(f"{dn}.F7.gone", "PASS" if L.ping_stats(sp, 2, wait=1)[1] == 0 else "FAIL",
                  f"secondary address {sp} no longer answers after `addr rm`")


SEC = {"hosta": "192.168.18", "hostc": "192.168.89"}


def d_lan2(ctx):
    ctx.dut.edit(["addr", "add", "lan", f"{SEC[ctx.node]}.1/24"], "F9")


def c_lan2(ctx):
    t = ctx.t
    sec = SEC[dut_of(ctx)]
    L.sh(f"ip addr add {sec}.50/24 dev ens19", ns=NS)
    t.run("F9.ping", lambda: (L.ping_stats(f"{sec}.1", 3, ns=NS, src=f"{sec}.50")[1] == 3,
                              f"the firewall answers on its second LAN network {sec}.1"))
    j = L.http_json(WEB, 8081, ns=NS, src=f"{sec}.50")
    t.rec("F9.nat", "PASS" if jfield(j, "client") == wan(dut_of(ctx)) else "FAIL",
          f"a host in the second LAN network is masqueraded: {jfield(j, 'client')}")
    L.sh(f"ip addr del {sec}.50/24 dev ens19", ns=NS)


def d_lan2_rm(ctx):
    ctx.dut.edit(["addr", "rm", "lan", f"{SEC[ctx.node]}.1/24"], "F9.rm")


def d_wan_ssh_closed(ctx):
    ctx.dut.mutate("E4", lambda c: c["firewall"].update(wan_to_local=["icmp"]), tags="firewall")


def w_wan_ssh_closed(ctx):
    for dn in ("hosta", "hostc"):
        w = wan(dn)
        ctx.t.rec(f"{dn}.E4.ssh", "PASS" if L.tcp_probe(w, 22) == "dropped" else "FAIL", "ssh on the WAN dropped with wan_to_local [icmp]")
        ctx.t.rec(f"{dn}.E4.icmp", "PASS" if L.ping_stats(w, 3)[1] == 3 else "FAIL", "ping still answered")


def d_wan_ssh_logged(ctx):
    rc, out = ctx.dut.dmzctl(["conn", "drops", "--src", L.COORD_HOST, "--port", "22", "-n", "10"])
    ctx.t.rec("E4.logged", "PASS" if rc == 0 and "22" in out else "FAIL", f"the dropped ssh attempt is logged: {out[-160:]}")


def d_flowtable(ctx):
    ctx.dut.mutate("F12", lambda c: c.setdefault("performance", {}).update(flowtable=True), tags="firewall")


def c_flowtable(ctx):
    t = ctx.t
    j = L.http_json(WEB, 8081, ns=NS)
    t.rec("F12.nat", "PASS" if jfield(j, "client") == wan(dut_of(ctx)) else "FAIL", f"NAT still correct with the flowtable: {j}")
    c_iperf(ctx, "P2")


def d_flowtable_check(ctx):
    rs = L.sh("nft list ruleset")[1]
    ctx.t.rec("F12.rule", "PASS" if "flowtable" in rs and "flow add" in rs else "FAIL", "flowtable and the offload rule are in the ruleset")


def c_iperf(ctx, tid):
    t = ctx.t
    import json as _json
    port = 5201 if ctx.node == "cli1" else 5202       # one iperf3 server per client: a server takes one at a time
    for proto, extra in (("tcp", ""), ("udp", "-u -b 300M")):
        rc, out = L.sh(f"iperf3 -c {WEB} -p {port} -t 6 -J {extra}", ns=NS, timeout=60)
        try:
            j = _json.loads(out)
            end = j["end"]
            bps = (end.get("sum_received") or end.get("sum") or {}).get("bits_per_second", 0)
            loss = (end.get("sum") or {}).get("lost_percent", 0)
            ok = bps > 50e6 and (proto == "tcp" or loss < 20)
            t.rec(f"{tid}.{proto}", "PASS" if ok else "FAIL", f"through the firewall: {bps / 1e6:.0f} Mbit/s" + (f", loss {loss:.1f}%" if proto == "udp" else ""))
        except (ValueError, KeyError):
            t.rec(f"{tid}.{proto}", "FAIL", f"iperf3 rc={rc}: {out[-200:]}")


def c_perf(ctx):
    c_iperf(ctx, "P1")


def c_flood(ctx):
    """P3: many short connections; conntrack copes."""
    t = ctx.t
    import concurrent.futures as cf
    import socket

    def one(_):
        with L.in_ns(NS):
            try:
                s = socket.create_connection((WEB, 9000), timeout=5)
                s.close()
                return True
            except OSError:
                return False

    t0 = time.time()
    n = 8000
    with cf.ThreadPoolExecutor(64) as ex:
        ok = sum(ex.map(one, range(n)))
    t.rec("P3.client", "PASS" if ok >= n * 0.99 else "FAIL", f"{ok}/{n} short connections in {time.time() - t0:.0f}s")


def d_flood_check(ctx):
    t = ctx.t
    rc, out = L.sh("conntrack -C; sysctl -n net.netfilter.nf_conntrack_max; conntrack -S | head -3")
    ctx.t.rec("P3.table", "PASS" if rc == 0 else "FAIL", f"conntrack count/max after the burst: {' '.join(out.split()[:2])}")
    st = L.sh("systemctl is-active nftables knot-resolver kea-dhcp4")[1].split()
    t.rec("P3.alive", "PASS" if st == ["active"] * 3 or "failed" not in st else "FAIL", f"services after the burst {st}")


def c_flow_stop(ctx):
    th = ctx.data.get("flow")
    if not th:
        return
    th.stop()
    th.join(timeout=15)
    dur = time.time() - th.t0
    ctx.t.rec("F10", "PASS" if not th.failed else "FAIL",
              f"one TCP flow through the NAT for {dur:.0f}s, {th.sent} echoes, across {'a broken flow at ' + th.failed if th.failed else 'every apply and restart'}")


def d_deny(ctx):
    ctx.dut.mutate("F2", lambda c: c["firewall"].update(lan_to_wan="deny"), tags="firewall")


def c_deny(ctx):
    t = ctx.t
    st = L.tcp_probe(WEB, 8081, timeout=4, ns=NS)
    t.rec("F2.blocked", "PASS" if st in ("dropped", "unreachable", "refused") else "FAIL", f"lan_to_wan deny: tcp to cliw is {st}")
    t.rec("F2.fw", "PASS" if L.ping_stats(info(ctx)["lan"], 2, ns=NS)[1] == 2 else "FAIL", "the firewall itself stays reachable")


def d_deny_check(ctx):
    rc, out = ctx.dut.dmzctl(["conn", "drops", "--src", INFO[ctx.node]["res"], "-n", "10"])
    ctx.t.rec("F2.logged", "PASS" if rc == 0 and "8081" in out else "FAIL", f"the blocked flow is logged: {out[-160:]}")


def d_nodns(ctx):
    ctx.dut.mutate("E7", lambda c: c["firewall"].update(lan_to_local=["ssh", "dhcp", "icmp"]), tags="firewall")


def c_nodns(ctx):
    i = info(ctx)
    st = L.dig(i["lan"], "example.com", opts="+time=2 +tries=1", ns=NS)[0]
    ctx.t.rec("E7.udp", "PASS" if st == "TIMEOUT" else "FAIL", f"dns query to the LAN address without `dns` in lan_to_local: {st}")
    ctx.t.rec("E7.tcp", "PASS" if L.tcp_probe(i["lan"], 53, timeout=3, ns=NS) == "dropped" else "FAIL", "tcp/53 dropped")
    try:
        with L.in_ns(NS):
            dhcpc.discover("ens19", dhcpc.random_mac(), timeout=3)
        ctx.t.rec("E7.dhcp", "PASS", "DHCP unaffected")
    except dhcpc.DhcpError as ex:
        ctx.t.rec("E7.dhcp", "FAIL", str(ex))


def d_nodns_check(ctx):
    rc, out = ctx.dut.dmzctl(["conn", "drops", "--src", INFO[ctx.node]["res"], "--port", "53", "-n", "10"])
    ctx.t.rec("E7.logged", "PASS" if rc == 0 and "53" in out else "FAIL", f"the dropped DNS query is logged: {out[-160:]}")


def d_nodhcp(ctx):
    ctx.dut.mutate("H8", lambda c: c["lan"]["dhcp"].update(enabled=False), tags="dhcp")


def c_nodhcp(ctx):
    try:
        with L.in_ns(NS):
            dhcpc.discover("ens19", dhcpc.random_mac(), timeout=3)
        ctx.t.rec("H8", "FAIL", "got an offer with dhcp.enabled false")
    except dhcpc.NoReply:
        ctx.t.rec("H8", "PASS", "no DHCP offer with dhcp.enabled false")


def d_nodhcp_check(ctx):
    st = L.sh(["systemctl", "is-active", "kea-dhcp4"])[1]
    ctx.t.rec("H8.kea", "PASS" if st != "active" else "FAIL", f"kea-dhcp4 is {st}")


def d_reserve(ctx):
    ctx.dut.apply(ctx.data["base"], "restore")
    i = INFO[ctx.node]
    ctx.dut.edit(["dhcp", "reserve", "--host", "rig7", "--mac", "02:00:00:cc:07:07", "--ip", f"{i['net']}.60"], "H7")


def c_reserve(ctx):
    i = info(ctx)
    with L.in_ns(NS):
        try:
            ls = dhcpc.discover_request("ens19", "02:00:00:cc:07:07", hostname="rig7")
            ctx.t.rec("H7", "PASS" if ls.ip == f"{i['net']}.60" else "FAIL", f"new reservation gave {ls.ip} (want {i['net']}.60)")
            dhcpc.release(ls)
        except dhcpc.DhcpError as ex:
            ctx.t.rec("H7", "FAIL", str(ex))


def d_nodnsd(ctx):
    ctx.dut.apply(ctx.data["base"], "restore2")
    ctx.dut.mutate("I7", lambda c: c["lan"]["dns"].update(enabled=False), tags="dns,dhcp")


def c_nodnsd(ctx):
    i = info(ctx)
    t = ctx.t
    t.rec("I7.query", "PASS" if L.dig(i["lan"], "example.com", opts="+time=2 +tries=1", ns=NS)[0] == "TIMEOUT" else "FAIL",
          "no DNS answer from the firewall with dns.enabled false")
    with L.in_ns(NS):
        try:
            ls = dhcpc.discover_request("ens19", dhcpc.random_mac(), timeout=4)
            want = [x for x in ("172.16.77.11", "172.16.77.21", "172.16.77.22")]
            t.rec("I7.dhcp", "PASS" if ls.dns == want else "FAIL", f"DHCP hands out wan.dns {ls.dns} (want {want})")
            dhcpc.release(ls)
        except dhcpc.DhcpError as ex:
            t.rec("I7.dhcp", "FAIL", str(ex))


def d_nodnsd_check(ctx):
    st = L.sh(["systemctl", "is-active", "knot-resolver"])[1]
    ctx.t.rec("I7.knot", "PASS" if st != "active" else "FAIL", f"knot-resolver is {st}")
    st = L.sh(["systemctl", "is-active", "dnsdist"])[1]
    ctx.t.rec("I7.dnsdist", "PASS" if st != "active" else "FAIL", f"dnsdist is {st}")


def d_restore(ctx):
    ctx.dut.apply(ctx.data["base"], "restore-final")
    rc, out, dt = ctx.dut.ansible()
    m = re.search(r"changed=(\d+)", out)
    ctx.t.rec("C4", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
              f"after the removals and the restore a further apply changes nothing (changed={m.group(1) if m else '?'})")


# ------------------------------------------------------------ refusals (C6, D9) and NIC renames (D1)
NFT_HASH = "nft -t list table inet dmz | grep -v 'packets' | md5sum"
PENDING_FWD = {"proto": "tcp", "port": 8099}


def pending_change(ctx):
    """The running config plus one port forward: a change whose apply must be refused or must fail."""
    new = copy.deepcopy(ctx.data["base"])
    new["firewall"]["port_forwards"] = list(new["firewall"]["port_forwards"]) + [
        dict(PENDING_FWD, to=INFO[ctx.node]["res"], to_port=80)]
    tmp = ctx.dut.write(new)
    rc, out = ctx.dut.validate(tmp)
    if rc:
        ctx.t.rec("refusal.config", "ERROR", f"the pending config does not validate: {out[-200:]}")
        return False
    ctx.dut.put_doc(tmp)
    return True


def loaded_8099():
    return "8099" in L.sh("nft list table inet dmz")[1]


def d_c6(ctx):
    """C6: `nft -c` rejects the rendered ruleset (a corrupted copy of the renderer): the apply fails and the old ruleset stays."""
    t, d = ctx.t, ctx.dut
    if not pending_change(ctx):
        return
    before = L.sh(NFT_HASH)[1]
    nft_file = "/etc/dmz/nftables.nft"
    file_before = open(nft_file).read()
    home = L.stage_broken_copy()
    rc, out, dt = d.ansible(tags="firewall", extra=["-e", "dmz_install_tools=false"], home=home)
    print(out[-1500:], flush=True)
    t.rec("C6.refused", "PASS" if rc != 0 and "validate" in out else "FAIL",
          f"apply with a corrupted ruleset: rc={rc} in {dt:.0f}s; {'nft -c failure reported' if 'validate' in out else out[-200:]}")
    t.rec("C6.old-ruleset", "PASS" if L.sh(NFT_HASH)[1] == before and not loaded_8099() else "FAIL",
          "the previously loaded ruleset is untouched (same hash, the pending forward is not loaded)")
    now = open(nft_file).read()
    t.rec("C6.file", "PASS" if now == file_before and L.C6_MARK not in now else "FAIL",
          f"{nft_file} still holds the last good ruleset")
    shutil.rmtree(home, ignore_errors=True)
    rc, out = d.apply(ctx.data["base"], "C6.restore")
    t.rec("C6.recover", "PASS" if rc == 0 and not loaded_8099() else "FAIL", "the clean apply of the original config works again")


def d_d9(ctx):
    """D9: with NetworkManager active the role refuses to run, before it changes anything."""
    t, d = ctx.t, ctx.dut
    unit = "NetworkManager.service"
    if L.sh(f"systemctl cat {unit}")[0] == 0:
        t.skip("D9", f"{unit} is installed here: not faking it")
        return
    runtime = f"/run/systemd/system/{unit}"
    with open(runtime, "w") as fh:
        fh.write("[Service]\nExecStart=/usr/bin/sleep infinity\n")
    L.sh("systemctl daemon-reload")
    try:
        rc, o = L.sh(f"systemctl start {unit}")
        active = L.sh(f"systemctl is-active {unit}")[1] == "active"
        if not t.rec("D9.fake", "PASS" if active else "ERROR", f"a stand-in {unit} is active"):
            return
        if not pending_change(ctx):
            return
        before = L.sh(NFT_HASH)[1]
        rc, out, dt = d.ansible()
        t.rec("D9", "PASS" if rc != 0 and "Another network manager is active" in out else "FAIL",
              f"apply with {unit} active: rc={rc} in {dt:.0f}s; "
              f"{'refused with the NetworkManager message' if 'Another network manager is active' in out else out[-300:]}")
        t.rec("D9.untouched", "PASS" if L.sh(NFT_HASH)[1] == before and not loaded_8099() else "FAIL",
              "nothing changed on the firewall")
    finally:
        L.sh(f"systemctl stop {unit}; rm -f {runtime}; systemctl daemon-reload; systemctl reset-failed {unit}")
    rc, out = d.apply(ctx.data["base"], "D9.restore")
    t.rec("D9.recover", "PASS" if rc == 0 and not loaded_8099() else "FAIL", "the apply works again once it is gone")


def rename_lan(ctx, name):
    """Apply the base config with the LAN NIC named `name`, renaming the live link (dmz_rename_links)."""
    d = ctx.dut
    cfg = copy.deepcopy(ctx.data["base"])
    cfg["lan"]["name"] = name
    tmp = d.write(cfg)
    rc, out = d.validate(tmp)
    if rc:
        return rc, out
    d.put_doc(tmp)
    rc, out, dt = d.ansible(extra=["-e", "dmz_rename_links=true"])
    print(out[-2500:], flush=True)
    time.sleep(6)
    return rc, f"{dt:.0f}s " + out[-300:]


def d_d1_set(ctx):
    """D1: the LAN NIC is renamed by MAC to lan0 (the WAN NIC is the management path and keeps its name)."""
    t = ctx.t
    mac = L.nic_mac("ens19")
    ctx.data["lan_mac"] = mac
    rc, out = rename_lan(ctx, "lan0")
    t.rec("D1.apply", "PASS" if rc == 0 else "FAIL", f"apply with lan.name lan0 and the live rename: rc={rc} {out[-200:]}")
    links = L.sh("ip -o link show")[1]
    t.rec("D1.name", "PASS" if L.nic_mac("lan0") == mac and "ens19" not in links else "FAIL",
          f"lan0 carries MAC {mac} and ens19 is gone")
    addr = L.sh("ip -4 -o addr show dev lan0")[1]
    t.rec("D1.address", "PASS" if INFO[ctx.node]["lan"] in addr else "FAIL", f"lan0 has {INFO[ctx.node]['lan']}: {addr}")
    rs = L.sh("nft list table inet dmz")[1]
    t.rec("D1.ruleset", "PASS" if 'iifname "lan0"' in rs and "ens19" not in rs else "FAIL", "the ruleset uses lan0 and not ens19")
    st = L.sh(["systemctl", "is-active", "kea-dhcp4"])[1]
    ports = L.sh("ss -lunp 'sport = :67'")[1]
    t.rec("D1.dhcp", "PASS" if st == "active" and "kea" in ports else "FAIL", f"kea-dhcp4 {st}, listening on udp/67: {ports[-100:]}")
    link = L.sh("grep -l 'Name=lan0' /etc/systemd/network/*.link")[1]
    t.rec("D1.link", "PASS" if link else "FAIL", f".link file by MAC: {link}")


def c_d1_probe(ctx):
    """D1, client side: DHCP, DNS and the WAN still work through the renamed NIC."""
    t, i = ctx.t, info(ctx)
    with L.in_ns(NS):
        try:
            ls = dhcpc.discover_request("ens19", dhcpc.random_mac(777), hostname="d1", timeout=6)
            t.rec("D1.lease", "PASS", f"a client got {ls.ip} through lan0")
            dhcpc.release(ls)
        except dhcpc.DhcpError as ex:
            t.rec("D1.lease", "FAIL", str(ex))
    r = L.dig_until(i["lan"], "example.com", ns=NS)    # cold resolver cache after the apply
    t.rec("D1.dns", "PASS" if r[0] == "NOERROR" else "FAIL", f"DNS through lan0 (after {r[5]}s)")
    t.rec("D1.nat", "PASS" if L.ping_stats(WEB, 3, ns=NS)[1] == 3 else "FAIL", "the client still reaches cliw through the firewall")


def d_d1_restore(ctx):
    t = ctx.t
    rc, out = rename_lan(ctx, "ens19")
    t.rec("D1.restore", "PASS" if rc == 0 and L.nic_mac("ens19") == ctx.data.get("lan_mac") else "FAIL",
          f"renamed back to ens19: rc={rc} {out[-160:]}")
    rc, out, dt = ctx.dut.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("D1.idempotent", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
          f"a further apply changes nothing (changed={m.group(1) if m else '?'})")


SOAK_MIN = 660          # H11 rides on the soak: a 600 s lease must have expired
H11_MAC_A, H11_MAC_B = "02:00:00:cc:11:0a", "02:00:00:cc:11:0b"


def soak_secs():
    return max(L.suite_opt("soak", 1800), SOAK_MIN)


def mem_used_mb():
    kv = {}
    with open("/proc/meminfo") as fh:
        for ln in fh:
            k, v = ln.split(":", 1)
            kv[k] = int(v.split()[0])
    return (kv["MemTotal"] - kv["MemAvailable"]) // 1024


def d_soak(ctx):
    """P5: the full soak (SUITE `soak: SECONDS`, default 1800): the loaded ruleset does not drift, memory does not grow."""
    t = ctx.t
    secs = soak_secs()
    time.sleep(1)
    cmd = "nft -t list table inet dmz"
    base = ruleset_norm(L.sh(cmd)[1])
    shown = False
    mem0 = mem_used_mb()
    samples, drift = [(0, mem0)], []
    t0 = time.time()
    while time.time() - t0 < secs:
        time.sleep(min(60, max(1, secs - (time.time() - t0))))
        L.rearm_deadman()
        now = ruleset_norm(L.sh(cmd)[1])
        if now != base:
            drift.append(int(time.time() - t0))
            if not shown:       # what changed, once: run 7 saw drift from 840 s on and could not say what
                shown = True
                import difflib
                print("--- P5 ruleset drift, first change:\n" + "\n".join(list(difflib.unified_diff(
                    base.splitlines(), now.splitlines(), "base", f"t+{drift[-1]}s", lineterm="", n=1))[:40]), flush=True)
        samples.append((int(time.time() - t0), mem_used_mb()))
    mem1 = samples[-1][1]
    peak = max(m for _, m in samples)
    t.rec("P5", "PASS" if not drift else "FAIL",
          f"ruleset drift over {secs}s: {'none' if not drift else 'changed at ' + str(drift[:5])}")
    t.rec("P5.mem", "PASS" if mem1 - mem0 < 100 else "FAIL",
          f"memory used {mem0} -> {mem1} MB (peak {peak}); samples {[m for _, m in samples][::max(1, len(samples) // 8)]}")
    rc, out = L.sh("nft list table inet dmz")
    t.rec("P5.table", "PASS" if rc == 0 else "FAIL", "table inet dmz is still loaded")


def c_h11_take(ctx):
    """H11, part 1: take a lease with a throwaway MAC and never renew it; while it is held nobody else gets that address."""
    t = ctx.t
    with L.in_ns(NS):
        a = dhcpc.discover_request("ens19", H11_MAC_A, hostname="h11a")
        ctx.data["h11"] = (a, time.time())
        t.rec("H11.time", "PASS" if a.lease_time == 600 else "FAIL", f"lease time {a.lease_time}s (want 600)")
        try:
            b = dhcpc.discover("ens19", H11_MAC_B, hostname="h11b", requested=a.ip)
            offered = b["yiaddr"]
            held = offered != a.ip
            detail = f"another client asking for {a.ip} was offered {offered}"
        except dhcpc.DhcpError as ex:
            held, detail = True, f"another client asking for {a.ip} was refused ({ex})"
    t.rec("H11.held", "PASS" if held else "FAIL", detail)


def c_h11_expired(ctx):
    """H11, part 2: 10+ minutes later the unrenewed lease has expired and its address is handed out again."""
    t = ctx.t
    a, t0 = ctx.data["h11"]
    wait = t0 + a.lease_time + 20 - time.time()
    if wait > 0:
        time.sleep(wait)
    with L.in_ns(NS):
        try:
            b = dhcpc.discover_request("ens19", H11_MAC_B, hostname="h11b", requested=a.ip)
            t.rec("H11.reuse", "PASS" if b.ip == a.ip else "FAIL",
                  f"{time.time() - t0:.0f}s after the first lease {a.ip} was handed to another client: got {b.ip}")
            dhcpc.release(b)
        except dhcpc.DhcpError as ex:
            t.rec("H11.reuse", "FAIL", str(ex))


def c_soak(ctx):
    """P5 client side: a mixed flow set through the firewall for the whole soak (http, udp, tcp, dns, ping, one long flow),
    and H11 inside it."""
    t, i = ctx.t, info(ctx)
    secs = soak_secs()
    end = time.time() + secs - 5
    long = LongFlow(NS)
    long.start()
    c_h11_take(ctx)
    bad, n, kinds = 0, 0, {}
    h11_done = False
    while time.time() < end:
        a, t0 = ctx.data["h11"]
        if not h11_done and time.time() > t0 + a.lease_time + 20:
            c_h11_expired(ctx)
            h11_done = True
        r = {
            "http": L.http_json(WEB, 8081, ns=NS) is not None,
            "udp": L.udp_echo(WEB, 9001, ns=NS) is not None,
            "tcp": L.tcp_probe(WEB, 9000, ns=NS) == "open",
            "dns": L.dig(i["lan"], "example.com", ns=NS, timeout=5)[0] == "NOERROR",
            "ping": L.ping_stats(WEB, 1, ns=NS)[1] == 1,
        }
        n += 1
        for k, ok in r.items():
            if not ok:
                bad += 1
                kinds[k] = kinds.get(k, 0) + 1
        time.sleep(1)
    if not h11_done:
        c_h11_expired(ctx)
    long.stop()
    long.join(timeout=15)
    t.rec("P5.client", "PASS" if bad == 0 else "FAIL", f"{n} rounds of http+udp+tcp+dns+ping through the firewall, {bad} failures {kinds}")
    t.rec("P5.flow", "PASS" if not long.failed else "FAIL",
          f"one TCP flow for {time.time() - long.t0:.0f}s, {long.sent} echoes{'; broke at ' + long.failed if long.failed else ''}")

# ------------------------------------------------------------------ N: dnsdist in front of Knot Resolver (DNS-DESIGN.md)
JHOST4, JHOST6 = "192.0.2.77", "2001:db8::77"


def dd_state():
    """(MainPID, active) of dnsdist."""
    pid = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    return pid, L.sh("systemctl is-active dnsdist")[1].strip()


def dq(server, name, qtype="A", ns=None, opts=""):
    """-> (status, [answer data]) from a dig."""
    st, fl, ans, rc, raw = L.dig(server, name, qtype, opts=opts, ns=ns)
    return st, sorted(a[-1] for a in ans)


def d_j_set(ctx):
    """N1: dns.overrides (hosts, a blocked zone, a refused zone, a zone forwarded to the client) and register_leases, applied with the role."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    dom = i["domain"]

    def f(c):
        c["lan"]["dns"]["register_leases"] = True
        c["dns"] = {"overrides": {
            "hosts": [{"name": f"jhost.{dom}", "address": [JHOST4, JHOST6]}],
            "zones": [{"zone": "ads.test", "action": "nxdomain"}, {"zone": "refused.test", "action": "refuse"},
                      {"zone": "fwd.test", "forward": [i["res"]]}]}}

    if d.mutate("N1", f, tags="dns,dhcp") is None:
        return
    pid, act = dd_state()
    ctx.data["dd_pid"] = pid
    t.rec("N1.dnsdist", "PASS" if act == "active" and pid not in ("", "0") else "FAIL", f"dnsdist is {act}, pid {pid}")
    rc, out = L.sh("ss -H -lunp 'sport = :53'")
    t.rec("N1.front", "PASS" if "dnsdist" in out and "kresd" not in out and "knot" not in out else "FAIL",
          f"udp/53 belongs to dnsdist alone: {out.strip()[:200]!r}")
    rc, out = L.sh("ss -H -lunp 'sport = :5301'")
    t.rec("N1.backend", "PASS" if "127.0.0.1:5301" in out else "FAIL", f"Knot Resolver listens on 127.0.0.1:5301: {out.strip()[:160]!r}")
    rc, out = L.sh("ss -H -lntp 'sport = :5199'")
    t.rec("N1.console", "PASS" if "127.0.0.1:5199" in out and "0.0.0.0:5199" not in out else "FAIL", f"the console is on loopback only: {out.strip()[:120]!r}")
    mode = L.sh("stat -c '%a %U:%G' /etc/dmz/dns-console.key")[1].strip()
    t.rec("N1.key", "PASS" if mode.startswith("640 root:") or mode.startswith("600 root:") else "FAIL", f"console key {mode}")
    rc, out = L.sh("dnsdist --check-config")
    t.rec("N1.check", "PASS" if rc == 0 else "FAIL", f"dnsdist --check-config rc={rc} {out[-120:]}")
    rc, out, dt = d.ansible(tags="dns,dhcp")
    m = re.search(r"changed=(\d+)", out)
    t.rec("N1.idempotent", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply rc={rc} changed={m.group(1) if m else '?'}")
    pid2, _ = dd_state()
    t.rec("N1.same-pid", "PASS" if pid2 == pid else "FAIL", f"a repeated apply does not restart dnsdist ({pid} -> {pid2})")


def c_j_query(ctx):
    """N2 to N6, client side: overrides, PTR, NODATA, a blocked and a refused zone, a zone forwarded to this client, names that do not exist."""
    t, i = ctx.t, info(ctx)
    lan, dom, res = i["lan"], i["domain"], i["res"]
    ok, out = L.systemd_run("rig-dnsstub", f"python3 {L.STATE}/bin/dnsstub.py --bind {res} --port 53", ns=NS)
    t.rec("N.stub", "PASS" if ok else "FAIL", f"a DNS stub on {res}:53 (the forwarded zone's server) {out[-100:]}")
    time.sleep(6)                                    # dnsdist's health check marks the new pool up
    g = lambda name, qt="A", **kw: dq(lan, name, qt, ns=NS, **kw)
    t.rec("N2.a", "PASS" if g(f"jhost.{dom}") == ("NOERROR", [JHOST4]) else "FAIL", f"jhost.{dom} A -> {g(f'jhost.{dom}')}")
    t.rec("N2.aaaa", "PASS" if g(f"jhost.{dom}", "AAAA") == ("NOERROR", [JHOST6]) else "FAIL", f"jhost.{dom} AAAA -> {g(f'jhost.{dom}', 'AAAA')}")
    t.rec("N2.nodata", "PASS" if g(f"jhost.{dom}", "TXT") == ("NOERROR", []) else "FAIL", f"jhost.{dom} TXT -> {g(f'jhost.{dom}', 'TXT')} (want NOERROR, no data)")
    rc, out = L.sh(f"dig +time=3 +tries=2 +short -x {JHOST4} @{lan}", ns=NS)
    t.rec("N2.ptr", "PASS" if f"jhost.{dom}" in out else "FAIL", f"PTR {JHOST4} -> {out.strip()!r}")
    t.rec("N3.nxdomain", "PASS" if g("x.ads.test")[0] == "NXDOMAIN" else "FAIL", f"x.ads.test -> {g('x.ads.test')}")
    t.rec("N3.refused", "PASS" if g("x.refused.test")[0] == "REFUSED" else "FAIL", f"x.refused.test -> {g('x.refused.test')}")
    t.rec("N4.forward", "PASS" if g("x.fwd.test") == ("NOERROR", ["192.0.2.53"]) else "FAIL", f"x.fwd.test via the stub on this client -> {g('x.fwd.test')}")
    t.rec("N5.absent", "PASS" if g(f"nobody.{dom}")[0] == "NXDOMAIN" else "FAIL",
          f"a name under {dom} that nobody registered -> {g(f'nobody.{dom}')} (the zone registers lease names: the box answers for it)")
    t.rec("N5.reservation", "PASS" if i["res"] in g(f"{rigcfg.CLIENT_NAME}.{dom}")[1] else "FAIL", f"the reservation still answers: {g(f'{rigcfg.CLIENT_NAME}.{dom}')}")
    t.rec("N5.public", "PASS" if g("example.com")[0] == "NOERROR" else "FAIL", f"example.com -> {g('example.com')} (through Knot Resolver)")
    st, fl, ans, rc, raw = L.dig(lan, "sigok.verteiltesysteme.net", opts="+dnssec", ns=NS)
    t.rec("N5.dnssec", "PASS" if st == "NOERROR" and "ad" in fl else "FAIL", f"DNSSEC validation behind dnsdist: {st} {fl}")


def c_j_lease(ctx):
    """N7, client side: a DHCP client that sends a hostname (it keeps the lease until the next block releases it)."""
    t = ctx.t
    with L.in_ns(NS):
        try:
            ls = dhcpc.discover_request("ens19", dhcpc.random_mac(4242), hostname="jlease")
            ctx.data["jlease"] = ls
            t.rec("N7.lease", "PASS", f"client 'jlease' holds {ls.ip}")
        except dhcpc.DhcpError as ex:
            t.rec("N7.lease", "FAIL", str(ex))


def d_j_sync(ctx):
    """N7, DUT side: the stage 1 stand-in turns the active Kea leases into names (the stage 2 daemon does this event-driven)."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    rc, out = d.dmzctl(["dns", "leases", "--sync"])
    t.rec("N7.sync", "PASS" if rc == 0 and f"jlease.{i['domain']}" in out and "reloaded" in out else "FAIL", f"dmzctl dns leases --sync rc={rc}: {out[-300:]}")
    pid, act = dd_state()
    t.rec("N7.same-pid", "PASS" if pid == ctx.data.get("dd_pid") else "FAIL", f"dnsdist was not restarted ({ctx.data.get('dd_pid')} -> {pid})")


def c_j_lease_check(ctx):
    t, i = ctx.t, info(ctx)
    lan, dom = i["lan"], i["domain"]
    ls = ctx.data.get("jlease")
    if ls is None:
        t.skip("N7.name", "no lease")
        return
    st, ans = dq(lan, f"jlease.{dom}", ns=NS)
    t.rec("N7.name", "PASS" if (st, ans) == ("NOERROR", [ls.ip]) else "FAIL", f"jlease.{dom} -> {st} {ans} (lease {ls.ip})")
    rc, out = L.sh(f"dig +time=3 +tries=2 +short -x {ls.ip} @{lan}", ns=NS)
    t.rec("N7.ptr", "PASS" if f"jlease.{dom}" in out else "FAIL", f"PTR {ls.ip} -> {out.strip()!r}")
    st6, ans6 = dq(lan, f"jlease.{dom}", "AAAA", ns=NS)
    t.rec("N7.nodata", "PASS" if (st6, ans6) == ("NOERROR", []) else "FAIL", f"jlease.{dom} AAAA -> {st6} {ans6} (the name exists: NODATA, not NXDOMAIN)")
    with L.in_ns(NS):
        try:
            dhcpc.release(ls)
        except (OSError, dhcpc.DhcpError):
            pass


def d_j_unsync(ctx):
    t, d = ctx.t, ctx.dut
    time.sleep(2)
    rc, out = d.dmzctl(["dns", "leases", "--sync"])
    t.rec("N7.unsync", "PASS" if rc == 0 and "jlease" not in out.split("skipped")[0] else "FAIL", f"after the release: rc={rc} {out[-200:]}")


def c_j_lease_gone(ctx):
    t, i = ctx.t, info(ctx)
    st, ans = dq(i["lan"], f"jlease.{i['domain']}", ns=NS)
    t.rec("N7.gone", "PASS" if st == "NXDOMAIN" else "FAIL", f"the released lease's name -> {st} {ans}")


def d_j_live_add(ctx):
    """N8: `dmzctl dns override` changes a name with no restart and no Ansible."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    t0 = time.time()
    rc, out = d.dmzctl(["dns", "override", "host", "add", f"jlive.{i['domain']}", "192.0.2.88"])
    pid, _ = dd_state()
    t.rec("N8.add", "PASS" if rc == 0 and "reloaded" in out and time.time() - t0 < 20 else "FAIL", f"override host add rc={rc} in {time.time() - t0:.1f}s: {out[-200:]}")
    t.rec("N8.same-pid", "PASS" if pid == ctx.data.get("dd_pid") else "FAIL", f"dnsdist pid {ctx.data.get('dd_pid')} -> {pid}")
    rc, out = d.dmzctl(["dns", "override", "zone", "add", "late.test", "--block", "nxdomain"])
    t.rec("N8.zone", "PASS" if rc == 0 else "FAIL", f"override zone add rc={rc}: {out[-160:]}")
    rc, out = d.dmzctl(["dns", "override", "list"])
    t.rec("N8.list", "PASS" if rc == 0 and f"jlive.{i['domain']}" in out and "late.test" in out else "FAIL", out[-300:])


def c_j_live_q1(ctx):
    t, i = ctx.t, info(ctx)
    dom = i["domain"]
    r = dq(i["lan"], f"jlive.{dom}", ns=NS)
    t.rec("N8.query", "PASS" if r == ("NOERROR", ["192.0.2.88"]) else "FAIL", f"jlive.{dom} -> {r}")
    r = dq(i["lan"], "x.late.test", ns=NS)
    t.rec("N8.zone-query", "PASS" if r[0] == "NXDOMAIN" else "FAIL", f"x.late.test -> {r}")


def d_j_live_rm(ctx):
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    rc1, o1 = d.dmzctl(["dns", "override", "host", "rm", f"jlive.{i['domain']}"])
    rc2, o2 = d.dmzctl(["dns", "override", "zone", "rm", "late.test"])
    pid, _ = dd_state()
    t.rec("N8.rm", "PASS" if rc1 == 0 and rc2 == 0 and pid == ctx.data.get("dd_pid") else "FAIL", f"rm rc={rc1},{rc2}; pid {pid}; {o1[-80:]} {o2[-80:]}")


def c_j_live_q2(ctx):
    t, i = ctx.t, info(ctx)
    r = dq(i["lan"], f"jlive.{i['domain']}", ns=NS)
    t.rec("N8.removed", "PASS" if r[0] == "NXDOMAIN" else "FAIL", f"jlive after the removal -> {r}")
    r = dq(i["lan"], "x.late.test", ns=NS)
    t.rec("N8.zone-removed", "PASS" if r[0] != "NXDOMAIN" or r[1] else "FAIL", f"x.late.test after the removal -> {r} (no longer blocked: whatever the real answer is)")


def d_j_bad(ctx):
    """N9: a data file that is not valid Lua: dmzReload() keeps the table in force and `dmzctl dns reload` says so."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    path = "/etc/dmz/dns-overrides.lua"
    good = open(path).read()
    ctx.data["dd_good"] = good
    with open(path, "w") as fh:
        fh.write(good + "\nreturn {\n")
    rc, out = d.dmzctl(["dns", "reload"])
    t.rec("N9.refused", "PASS" if rc != 0 and "previous table" in out else "FAIL", f"dns reload with a broken file: rc={rc} {out[-200:]}")


def c_j_bad_q(ctx):
    t, i = ctx.t, info(ctx)
    r = dq(i["lan"], f"jhost.{i['domain']}", ns=NS)
    t.rec("N9.in-force", "PASS" if r == ("NOERROR", [JHOST4]) else "FAIL", f"the table that was in force still answers: {r}")


def d_j_bad_restore(ctx):
    t, d = ctx.t, ctx.dut
    open("/etc/dmz/dns-overrides.lua", "w").write(ctx.data["dd_good"])
    rc, out = d.dmzctl(["dns", "reload"])
    t.rec("N9.restore", "PASS" if rc == 0 and "reloaded" in out else "FAIL", f"rc={rc} {out[-120:]}")


def d_j_crash(ctx):
    """N10: dnsdist killed is back within seconds; Knot Resolver stopped is a fast SERVFAIL (not a client that waits), and answers again when it is back."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    pid, _ = dd_state()
    L.sh("systemctl kill -s KILL dnsdist")
    up, t0 = False, time.time()
    while time.time() - t0 < 15:
        p2, act = dd_state()
        if act == "active" and p2 not in ("", "0", pid):
            up = True
            break
        time.sleep(0.5)
    t.rec("N10.restart", "PASS" if up else "FAIL", f"dnsdist back after {time.time() - t0:.1f}s as pid {dd_state()[0]} (was {pid})")
    time.sleep(3)
    st, ans = dq("127.0.0.1", f"jhost.{i['domain']}")
    t.rec("N10.table", "PASS" if (st, ans) == ("NOERROR", [JHOST4]) else "FAIL", f"the table is back on its own after the restart: {st} {ans}")
    ctx.data["dd_pid"] = dd_state()[0]
    L.sh("systemctl stop knot-resolver")
    time.sleep(7)                                    # two failed health checks
    t0 = time.time()
    st, ans = dq("127.0.0.1", "example.com", opts="+time=3 +tries=1")
    dt = time.time() - t0
    t.rec("N10.servfail", "PASS" if st == "SERVFAIL" and dt < 2.5 else "FAIL", f"Knot stopped: example.com -> {st} in {dt:.1f}s (want SERVFAIL, quickly)")
    st, ans = dq("127.0.0.1", f"jhost.{i['domain']}")
    t.rec("N10.overrides-still", "PASS" if (st, ans) == ("NOERROR", [JHOST4]) else "FAIL", f"an override does not need the backend: {st} {ans}")
    L.sh("systemctl start knot-resolver")
    ok = False
    for _ in range(40):
        if dq("127.0.0.1", "example.com", opts="+time=2 +tries=1")[0] == "NOERROR":
            ok = True
            break
        time.sleep(1)
    t.rec("N10.recover", "PASS" if ok else "FAIL", "Knot Resolver started again: answers through dnsdist without touching it")


def d_j_obs(ctx):
    """N11: the history shows the zone's queries (query_log), `dns stats` shows dnsdist's counters."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    rc, out = d.dmzctl(["dns", "history", "-n", "0", "--since", "1h", "--name", f"jhost.{i['domain']}"])
    t.rec("N11.history", "PASS" if rc == 0 and f"jhost.{i['domain']}" in out and "NOERROR" in out else "FAIL", f"dns history --name jhost: {out[-200:]}")
    rc, out = d.dmzctl(["dns", "history", "-n", "0", "--since", "1h", "--name", "x.ads.test"])
    t.rec("N11.history-block", "PASS" if rc == 0 and "NXDOMAIN" in out else "FAIL", f"a blocked name is logged too: {out[-160:]}")
    rc, out = d.dmzctl(["dns", "stats"])
    t.rec("N11.stats", "PASS" if rc == 0 and "queries from clients" in out and "answered by the box" in out else "FAIL", out[-300:])


def d_j_restore(ctx):
    t = ctx.t
    ctx.dut.apply(ctx.data["base"], "N.restore", tags="dns,dhcp")
    L.stop_unit("rig-dnsstub")
    rc, out = L.sh("test -s /etc/dmz/dns-leases.lua && echo present")
    t.rec("N.restore", "PASS", f"base config applied again (lease file {'kept' if 'present' in out else 'absent'}; dnsdist ignores names outside registering zones)")


def c_j_clean(ctx):
    L.stop_unit("rig-dnsstub")



PENDING = "/var/lib/dmz/apply/pending.json"


def _clear_pending(t, why):
    """An apply that waits for its confirm blocks every in-process apply (R-APPLY-56) and is rolled back only when a daemon starts (Q-APPLY-3). A block that
    leaves one behind (run 215: confirm was broken) would stop the rest of the run, so start a daemon until it has rolled the apply back, then stop it."""
    import subprocess
    if not os.path.exists(PENDING):
        return
    if os.path.exists("/run/dmz/dmzd.sock"):
        L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock")
    d = subprocess.Popen([os.path.join(L.HOME_DIR, "bin", "dmzd"), "serve", "--no-resolv-conf", "--config", "/etc/dmz/gateway.yml"], cwd=L.HOME_DIR, env=L.rig_env(),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gone = L.eventually(lambda: not os.path.exists(PENDING), within=90, every=2)
    d.terminate()
    try:
        d.wait(timeout=10)
    except subprocess.TimeoutExpired:
        d.kill()
    L.sh("rm -f /run/dmz/dmzd.sock")
    t.rec("AP.clean", "PASS" if gone else "FAIL", f"{why}: a pending apply was left on the node; a starting daemon rolled it back={gone}")


def d_pending_clear(ctx):
    _clear_pending(ctx.t, "before the run")
    # R-CLI-57: a node that an earlier run left under Terraform (the marker is state on the node, it survives the run) refuses every local edit; a suite starts
    # from a known state, so release it first (the designed way back, `dmzctl unmanage`, root on the node).
    if os.path.exists("/var/lib/dmz/managed"):
        rc, out = _dmzctl_daemon(["unmanage", "--yes"])   # ctx.dut is None in this block (run 724): the staged dmzctl, called directly
        gone = not os.path.exists("/var/lib/dmz/managed")
        ctx.t.rec("clean.unmanage", "PASS" if rc == 0 and gone else "FAIL", f"a Terraform marker left by an earlier run is released before the run: rc={rc}, marker gone={gone}: {out[-160:]}")


def _dmzctl_daemon(args, extra_env=None, timeout=120):
    """dmzctl with the daemon path: the rig's DMZ_APPLY_VARS (which selects the in-process engine, R-APPLY-49) is removed."""
    import shlex
    import subprocess
    env = {k: v for k, v in L.rig_env().items() if k != "DMZ_APPLY_VARS"}
    env.update(extra_env or {})
    argv = L.dmzctl_argv() + (shlex.split(args) if isinstance(args, str) else list(args))
    try:
        cp = subprocess.run(argv, cwd=L.HOME_DIR, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


def b_daemon_path(ctx):
    """AP: R-APPLY-49, R-APPLY-52, R-APPLY-53, Q-APPLY-10. An edit goes through the daemon: with DMZ_CONFIRM_NOW it is applied and confirmed at once and saved;
    without it, it is applied but not saved until `dmzctl confirm`; an edit nobody confirms is rolled back at the end of the window and gateway.yml is as it was.
    The rig's DMZ_APPLY_VARS stays out of these calls, so they take the daemon path (the other blocks stay in-process)."""
    t, d, i = ctx.t, ctx.dut, INFO[ctx.node]
    name = f"apdp.{i['domain']}"
    addr = "192.0.2.77"
    cfg = lambda: open(d.cfg_path).read()
    # the rig nodes run no dmzd service: this block starts the daemon from the staged binaries, leaving resolv.conf alone as the rig's other applies do,
    # and stops it at the end (a daemon left running would hold the apply lock against the in-process blocks that follow)
    import subprocess
    if os.path.exists("/run/dmz/dmzd.sock"):
        L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock")
    daemon = subprocess.Popen([os.path.join(L.HOME_DIR, "bin", "dmzd"), "serve", "--no-resolv-conf", "--config", d.cfg_path], cwd=L.HOME_DIR, env=L.rig_env(),
                              stdout=subprocess.DEVNULL, stderr=open("/tmp/dmzd-ap.log", "w"))
    try:
        _daemon_path_checks(ctx, t, d, name, addr, cfg)
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=10)
        except subprocess.TimeoutExpired:
            daemon.kill()
        L.sh("rm -f /run/dmz/dmzd.sock")
        _clear_pending(t, "after the daemon-path block")


def b_unit(ctx):
    """AR: S-9, R-SEC-25. The packaged dmzd.service (from the build tarball, with a drop-in that points it at the rig's config and leaves resolv.conf alone) is started
    by systemd, so the confinement directives are in force; an edit then goes through it and is confirmed, nothing is killed or refused by the filter, and the
    unit's exposure score is recorded. The unit and the drop-in are removed afterwards."""
    t, d = ctx.t, ctx.dut
    src = "/var/lib/dmz-rig/dmzd/unit/dmzd.service"
    if not os.path.exists(src):
        t.rec("AR.unit.file", "FAIL", f"{src} is not in the build tarball")
        return
    unit, dropin = "/etc/systemd/system/dmzd.service", "/etc/systemd/system/dmzd.service.d"
    env = L.rig_env()
    L.sh("systemctl stop dmzd.service 2>/dev/null; pkill -x dmzd; rm -f /run/dmz/dmzd.sock")
    try:
        shutil.copyfile(src, unit)
        os.makedirs(dropin, exist_ok=True)
        with open(f"{dropin}/rig.conf", "w") as fh:
            fh.write("[Service]\nExecStart=\nExecStart=/usr/bin/dmzd serve --no-resolv-conf --config %s\n" % d.cfg_path
                     + "".join(f"Environment={k}={env[k]}\n" for k in ("DMZ_HOME", "DMZ_APPLY_VARS") if k in env))
        L.sh("systemctl daemon-reload")
        rc, out = L.sh("systemctl start dmzd.service")
        up = L.eventually(lambda: os.path.exists("/run/dmz/dmzd.sock"), within=20, every=1)
        t.rec("AR.unit.start", "PASS" if up else "FAIL", "dmzd.service is running under the confinement and has its socket" if up else f"dmzd.service did not come up (rc={rc}): {L.sh('journalctl -u dmzd.service -n 15 --no-pager')[1][-400:]}")
        if not up:
            return
        name = f"arunit.{INFO[ctx.node]['domain']}"
        rc, out = _dmzctl_daemon(["dns", "override", "host", "add", name, "192.0.2.78"], {"DMZ_CONFIRM_NOW": "1"})
        st, ans = dq("127.0.0.1", name)
        t.rec("AR.unit.apply", "PASS" if rc == 0 and (st, ans) == ("NOERROR", ["192.0.2.78"]) else "FAIL", f"an edit applied through the confined daemon: rc={rc} answer {st} {ans}: {out[-200:]}")
        rc, out = _dmzctl_daemon(["dns", "override", "host", "rm", name], {"DMZ_CONFIRM_NOW": "1"})
        t.rec("AR.unit.undo", "PASS" if rc == 0 and dq("127.0.0.1", name)[0] == "NXDOMAIN" else "FAIL", f"the edit removed again: rc={rc}: {out[-200:]}")
        rc, active = L.sh("systemctl is-active dmzd.service")
        rc2, j = L.sh("journalctl -u dmzd.service --no-pager -o cat --since -10min")
        bad = [ln for ln in j.splitlines() if "SIGSYS" in ln or "Bad system call" in ln or "Operation not permitted" in ln]
        t.rec("AR.unit.quiet", "PASS" if active.strip() == "active" and not bad else "FAIL", f"state {active.strip()}; refused by the filter or a capability: {bad[:3]}")
        rc, sec = L.sh("systemd-analyze security dmzd.service --no-pager")
        m = re.search(r"Overall exposure level for dmzd.service: ([0-9.]+) (\w+)", sec)
        t.rec("AR.unit.score", "PASS" if m else "FAIL", f"systemd-analyze security: {m.group(1) + ' ' + m.group(2) if m else sec[-200:]}")
    finally:
        L.sh("systemctl stop dmzd.service; rm -f /run/dmz/dmzd.sock")
        for f in (unit, f"{dropin}/rig.conf"):
            try:
                os.remove(f)
            except OSError:
                pass
        try:
            os.rmdir(dropin)
        except OSError:
            pass
        L.sh("systemctl daemon-reload")
        _clear_pending(t, "after the unit block")


def _daemon_path_checks(ctx, t, d, name, addr, cfg):
    up = L.eventually(lambda: os.path.exists("/run/dmz/dmzd.sock"), within=20, every=1)
    t.rec("AP.daemon", "PASS" if up else "FAIL", "dmzd serve is running and has its socket" if up else "no /run/dmz/dmzd.sock after `dmzd serve`: the daemon path cannot be tested (/tmp/dmzd-ap.log)")
    if not up:
        return
    add = ["dns", "override", "host", "add", name, addr]
    rm = ["dns", "override", "host", "rm", name]
    rc, out = _dmzctl_daemon(add, {"DMZ_CONFIRM_NOW": "1"})
    st, ans = dq("127.0.0.1", name)
    t.rec("AP.confirm-now", "PASS" if rc == 0 and "confirmed" in out and name in cfg() and (st, ans) == ("NOERROR", [addr]) else "FAIL",
          f"edit with DMZ_CONFIRM_NOW: rc={rc}, saved={name in cfg()}, answer {st} {ans}: {out[-200:]}")
    rc, out = _dmzctl_daemon(rm)
    pending = "rolls back at" in out
    t.rec("AP.pending", "PASS" if rc == 0 and pending and name in cfg() else "FAIL",
          f"edit without confirm: rc={rc}, waits for confirm={pending}, file unchanged until confirm={name in cfg()}: {out[-200:]}")
    rc, out = _dmzctl_daemon(["confirm"])
    st, ans = dq("127.0.0.1", name)
    t.rec("AP.confirm", "PASS" if rc == 0 and "confirmed" in out and name not in cfg() and st == "NXDOMAIN" else "FAIL",
          f"dmzctl confirm: rc={rc}, saved={name not in cfg()}, answer {st} {ans}: {out[-200:]}")
    # the dead-man: an unconfirmed edit is rolled back when the window ends
    rc, out = _dmzctl_daemon(add)
    st, ans = dq("127.0.0.1", name)
    applied = rc == 0 and (st, ans) == ("NOERROR", [addr]) and name not in cfg()
    t.rec("AP.unconfirmed-applied", "PASS" if applied else "FAIL", f"unconfirmed edit applied live, not saved: rc={rc} answer {st} {ans} saved={name in cfg()}: {out[-200:]}")
    gone = L.eventually(lambda: dq("127.0.0.1", name)[0] == "NXDOMAIN", within=420, every=10)
    rc2, out2 = _dmzctl_daemon(["confirm"])
    t.rec("AP.rollback", "PASS" if gone and name not in cfg() and rc2 != 0 else "FAIL",
          f"after the window: name gone={gone}, file unchanged={name not in cfg()}, nothing left to confirm (rc={rc2}: {out2[-120:]})")


# ------------------------------------------------------------ AP.api: the LAN listener (R-API-8, R-API-3)
API_DIR = f"{L.STATE}/api-lan"
API_PORT = 8443


def _api_serve(ctx, listen_ip):
    """Start `dmzd serve --listen IP:8443` from the staged binaries with its own token, certificate and audit files (nothing under /etc/dmz is touched).
    True when the listener answers. The token is a secret and is never printed. The daemon is kept in ctx.data and stopped by _api_stop."""
    import subprocess
    os.makedirs(API_DIR, mode=0o700, exist_ok=True)
    dmzd = os.path.join(L.HOME_DIR, "bin", "dmzd")
    env = L.rig_env()
    tok = f"{API_DIR}/tokens.json"
    if not os.path.exists(tok):
        cp = subprocess.run([dmzd, "token", "--tokens", tok, "create", "rig-api-lan", "read"], capture_output=True, text=True, env=env)
        if cp.returncode:
            return False
        ctx.data["api_token"] = cp.stdout.strip()
    if os.path.exists("/run/dmz/dmzd.sock"):
        L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock")
    ctx.data["api_daemon"] = subprocess.Popen(
        [dmzd, "serve", "--no-resolv-conf", "--config", ctx.dut.cfg_path, "--listen", f"{listen_ip}:{API_PORT}", "--tokens", tok,
         "--cert", f"{API_DIR}/api.crt", "--key", f"{API_DIR}/api.key", "--audit", f"{API_DIR}/audit.log"],
        cwd=L.HOME_DIR, env=env, stdout=subprocess.DEVNULL, stderr=open("/tmp/dmzd-api-lan.log", "w"))
    return bool(L.eventually(lambda: os.path.exists("/run/dmz/dmzd.sock") and L.tcp_probe(listen_ip, API_PORT) == "open", within=20, every=1))


def _api_stop(ctx):
    p = ctx.data.pop("api_daemon", None)
    if p:
        p.terminate()
        try:
            p.wait(timeout=10)
        except Exception:                                              # noqa: BLE001
            p.kill()
    L.sh("rm -f /run/dmz/dmzd.sock")


def _api_publish(ctx):
    """The token goes to the client through the coordinator, never into a log."""
    if ctx.data.get("api_token") and ctx.sy:
        ctx.sy.put(f"a.api.token.{dut_of(ctx)}", ctx.data["api_token"])


def d_api_start(ctx):
    """AP.api.start: the listener runs on the LAN address while `api` is NOT in lan_to_local."""
    t, i = ctx.t, INFO[ctx.node]
    if "api" in ctx.dut.load()["firewall"].get("lan_to_local", []):
        t.rec("AP.api.start", "ERROR", "the base config already lists api in lan_to_local")
        return
    up = _api_serve(ctx, i["lan"])
    t.rec("AP.api.start", "PASS" if up else "FAIL",
          f"dmzd serve --listen {i['lan']}:{API_PORT} is up (api not in lan_to_local)" if up else "the listener did not come up (/tmp/dmzd-api-lan.log)")
    if up:
        _api_publish(ctx)
    else:
        _api_stop(ctx)


def _api_closed(ctx, who, state):
    """From `who` (client: the LAN address; wan: the WAN address) tcp/8443 is not open: dropped by the input chain, or refused.
    The WAN side runs on the coordinator, which has no partner: it probes the WAN address of every DUT of the rig (as x_nflog does)."""
    t = ctx.t
    duts = ("hosta", "hostc") if who == "wan" else (dut_of(ctx),)
    for dn in duts:
        name, ip = ("wan", wan(dn)) if who == "wan" else ("lan", INFO[dn]["lan"])
        got = L.tcp_probe(ip, API_PORT, ns=NS if who == "client" else None)
        t.rec(f"AP.api.{state}.{name}.closed.{dn}", "PASS" if got in ("dropped", "refused") else "FAIL",
              f"R-API-8: tcp/{API_PORT} on {ip} from the {who} side ({state}): {got}")


def c_api_closed(ctx):
    _api_closed(ctx, "client", "off")


def w_api_closed(ctx):
    _api_closed(ctx, "wan", "off")


def d_api_open(ctx):
    """AP.api.open: `api` joins lan_to_local; the daemon is stopped around the apply (no apply lock held) and started again with the same token."""
    t, i = ctx.t, INFO[ctx.node]
    _api_stop(ctx)
    old = ctx.dut.mutate("AP.api.open", lambda c: c["firewall"].update(lan_to_local=list(c["firewall"].get("lan_to_local", [])) + ["api"]), tags="firewall")
    rules = L.sh("nft list table inet dmz")[1]
    t.rec("AP.api.open.rule", "PASS" if old is not None and f"tcp dport {API_PORT} accept" in rules else "FAIL",
          "`api` in lan_to_local renders the tcp/8443 accept on the input chain")
    up = _api_serve(ctx, i["lan"])
    t.rec("AP.api.restart", "PASS" if up else "FAIL", "the listener is back on the LAN address" if up else "the listener did not come up (/tmp/dmzd-api-lan.log)")
    if up:
        _api_publish(ctx)


def _https_get(ip, path, token=None, ns=None):
    """(status, body) of a TLS GET with the certificate not verified (it is the daemon's own self-signed one); (None, error) when nothing answers."""
    import ssl
    import urllib.error
    import urllib.request
    sctx = ssl.create_default_context()
    sctx.check_hostname, sctx.verify_mode = False, ssl.CERT_NONE
    # One classic group keeps the ClientHello near 500 bytes. The default offers a post-quantum key share (1507 bytes, 1559 on the wire), and the
    # isonet NICs were MTU 9100 (runs 243 and 248) while the bridge between cli2 and hostc passes 1500: hostc's SYN-ACK says MSS 9060, so the hello goes as one packet that
    # the bridge drops silently (runs 243 and 248: the handshake timed out, nothing in the nft drop log). The MTU is its own check (AP.api.lan.mtu).
    sctx.set_ecdh_curve("prime256v1")
    req = urllib.request.Request(f"https://{ip}:{API_PORT}{path}", headers={"Authorization": f"Bearer {token}"} if token else {})
    with L.in_ns(ns):
        try:
            with urllib.request.urlopen(req, timeout=8, context=sctx) as r:
                return r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as ex:
            return ex.code, ""
        except OSError as ex:
            return None, f"{type(ex).__name__}: {ex}"


def c_api_open(ctx):
    """R-API-8 from a LAN client: TLS and a bearer token reach the API; no token or a wrong one is refused (R-API-3)."""
    t, dn = ctx.t, dut_of(ctx)
    ip = INFO[dn]["lan"]
    token = ctx.sy.get(f"a.api.token.{dn}", timeout=60) if ctx.sy else None
    if not token:
        t.rec(f"AP.api.lan.token.{dn}", "ERROR", "no token from the DUT")
        return
    t.rec(f"AP.api.lan.port.{dn}", "PASS" if L.tcp_probe(ip, API_PORT, ns=NS) == "open" else "FAIL", f"tcp/{API_PORT} on {ip} is open from the LAN client")
    rc, out = L.sh(f"ping -n -q -M do -c 2 -i 0.3 -W 2 -s 1472 {ip}", ns=NS, timeout=15)       # DF set, 1472 + 28 = 1500: the largest packet the rig carries (owner 2026-11-13: MTU 1500 max on every node)
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    sent, rcvd = (int(m.group(1)), int(m.group(2))) if m else (2, 0)
    t.rec(f"AP.api.lan.mtu.{dn}", "PASS" if rcvd == 2 else "FAIL",
          f"a 1500-byte packet (DF) to {ip}; a link that carries less drops a post-quantum TLS ClientHello silently: {rcvd}/{sent} answered")
    st, body = _https_get(ip, "/v1/version", token, ns=NS)
    t.rec(f"AP.api.lan.token.{dn}", "PASS" if st == 200 and "version" in body else "FAIL",
          f"GET /v1/version over TLS with a read token from the LAN client: {st}{'' if st == 200 else ' ' + body[:80]}")
    st, _ = _https_get(ip, "/v1/version", None, ns=NS)
    t.rec(f"AP.api.lan.notoken.{dn}", "PASS" if st == 401 else "FAIL", f"the same request without a token: {st} (want 401)")
    st, _ = _https_get(ip, "/v1/version", "not-a-token", ns=NS)
    t.rec(f"AP.api.lan.badtoken.{dn}", "PASS" if st == 401 else "FAIL", f"with a wrong token: {st} (want 401)")


def w_api_open(ctx):
    """The WAN side must not reach the listener even with `api` set (R-API-8: the LAN interfaces only)."""
    _api_closed(ctx, "wan", "on")


def d_api_end(ctx):
    """The audit line of the LAN request, then back to the base config and no listener."""
    t = ctx.t
    try:
        audit = open(f"{API_DIR}/audit.log").read()
    except OSError:
        audit = ""
    t.rec("AP.api.audit", "PASS" if "/v1/version" in audit else "FAIL",
          "R-API-3: the audit log has the request from the LAN client" if "/v1/version" in audit else "no audit line for /v1/version")
    _api_stop(ctx)
    shutil.rmtree(API_DIR, ignore_errors=True)
    ctx.dut.apply(ctx.data["base"], "AP.api.restore")
    rc, out, dt = ctx.dut.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("AP.api.restored", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
          f"the base config is back and a further apply changes nothing (changed={m.group(1) if m else '?'})")
    _clear_pending(t, "after the api-lan block")


def _raw_identifiers(node):
    """The MAC addresses, unicast addresses and host names this node really has: what an anonymized report must not contain."""
    macs, ips, names = set(), set(), set()
    rc, out = L.sh(["ip", "-j", "addr"])
    try:
        links = json.loads(out)
    except ValueError:
        links = []
    for l in links:
        m = (l.get("address") or "").lower()
        if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m) and m != "00:00:00:00:00:00" and not int(m[:2], 16) & 1:   # sit0 and tunnels have an IP as "address"
            macs.add(m)
        for a in l.get("addr_info", []):
            ip = ipaddress.ip_address(a["local"])
            if not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or (ip.version == 4 and ip.is_link_local)):
                ips.add(str(ip))
    for n in (L.sh(["hostname"])[1].strip(), L.sh(["hostname", "-s"])[1].strip()):
        if len(n) > 2:
            names.add(n.lower())
    return macs, ips, names


def _read_archive(path):
    out = {}
    with tarfile.open(path) as tf:
        for m in tf.getmembers():
            f = tf.extractfile(m)
            if f:
                out[m.name] = f.read().decode("utf-8", "replace")
    return out


def b_diag(ctx):
    """AQ: R-CLI-41, R-CLI-42, Q-DIAG-1. `dmzctl diag` on a real node: the archive has the manifest, the rates and the device detail; the anonymized
    one holds none of the node's own MAC addresses, unicast addresses or host names (the raw one does, so the check can fail) and keeps its structure."""
    t, d = ctx.t, ctx.dut
    anon, raw = "/tmp/dmz-diag-anon.tar.gz", "/tmp/dmz-diag-raw.tar.gz"
    for f in (anon, raw):
        L.sh(["rm", "-f", f])
    rc, out = d.dmzctl(["diag", "--anonymize", "--sample", "5", "--out", anon])
    t.rec("AQ.run", "PASS" if rc == 0 and os.path.exists(anon) else "FAIL", f"dmzctl diag --anonymize: rc={rc}: {out.strip()[-200:]}")
    if not os.path.exists(anon):
        return
    a = _read_archive(anon)
    try:
        man = json.loads(a.get("manifest.json", "{}"))
        num = json.loads(a.get("report.json", "{}"))
    except ValueError:
        man, num = {}, {}
    items = man.get("items", [])
    failed = sorted(i["name"] for i in items if not i.get("ok"))
    have = [k for k in ("cmd/ip-addr.txt", "cpu/stat.txt", "irq/interrupts.txt", "memory/meminfo.txt") if k in a]
    t.rec("AQ.items", "PASS" if len(have) == 4 and man.get("anonymized") and len(items) - len(failed) >= 15 else "FAIL",
          f"{len(items) - len(failed)} of {len(items)} items collected, core items {len(have)}/4; missing or failed (info): {failed[:12]}")
    series = num.get("cpu_busy_percent_per_second", [])
    t.rec("AQ.rates", "PASS" if len(series) == 5 and num.get("interrupts_per_second") else "FAIL",
          f"timing history {len(series)} readings, {len(num.get('interrupts_per_second', {}))} interrupt lines with a rate, devices {sorted(num.get('devices', {}))[:6]}")
    macs, ips, names = _raw_identifiers(ctx.node)
    text = "\n".join(a.values()).lower()
    hits, where = [], set()
    for k, vals in (("mac", macs), ("ip", ips), ("name", names)):
        for v in vals:
            pat = re.compile(r"(?<![0-9a-z:.-])" + re.escape(v) + r"(?![0-9a-z:.-])")
            if not pat.search(text):
                continue
            hits.append(k)
            for member, body in a.items():   # run 1919: say where; the value and its context go to the node's journal (Loki), never to the public log
                for m in pat.finditer(body.lower()):
                    where.add(f"{k}:{member}")
                    ctxt = body[max(0, m.start() - 80):m.end() + 80].replace("\n", " | ")
                    L.sh(["logger", "-t", "dmz-test-aq", f"AQ.no-leak {k} {v} in {member}: {ctxt}"])
    t.rec("AQ.no-leak", "PASS" if not hits and (macs or ips) else "FAIL",
          f"checked {len(macs)} MACs, {len(ips)} addresses, {len(names)} names against the anonymized archive: leaked kinds {sorted(set(hits)) or 'none'}"
          + (f"; in {sorted(where)[:8]} (context in the journal, tag dmz-test-aq)" if where else ""))
    devs = [l["ifname"] for l in json.loads(L.sh(["ip", "-j", "link"])[1] or "[]") if l.get("ifname") not in ("lo",)]
    t.rec("AQ.structure", "PASS" if devs and all(x in a.get("cmd/ip-addr.txt", "") for x in devs) and " inet " in a.get("cmd/ip-addr.txt", "") else "FAIL",
          f"device names and the shape of `ip addr` survive: {devs[:6]}")
    rc, out = d.dmzctl(["diag", "--sample", "0", "--out", raw])
    rt = "\n".join(_read_archive(raw).values()).lower() if os.path.exists(raw) else ""
    rawhit = [v for v in list(macs) + list(ips) if v in rt]
    t.rec("AQ.raw-has-them", "PASS" if rc == 0 and rawhit else "FAIL",
          f"the raw report holds {len(rawhit)} of the node's identifiers (so AQ.no-leak could have failed): rc={rc}")
    for f in (anon, raw):
        L.sh(["rm", "-f", f])



# ---- Terraform (single node): the provider drives a base document, a rule change, a refused document and the way back (R-API-1, Q-APPLY-10).
# Terraform runs on the DUT over the unix socket: the rendered firewall has no rule that admits the API listener, so a remote provider cannot reach it (Q-API-1).
# Only hostc takes part (the single-node DUT); the probes come from cliw, the WAN side. The steps are blocks so the DUT and the WAN alternate.
TF_DIR = "/var/lib/dmz-rig/tf"
_TF = {"daemon": None}

TF_MAIN = """terraform {
  required_providers { dmz = { source = "firewallers/dmz" } }
}
provider "dmz" { endpoint = "unix:///run/dmz/dmzd.sock" }
variable "wan_services" {
  type    = list(string)
  default = ["icmp"]
}
locals {
  base = yamldecode(file("${path.module}/base.yml"))
  doc  = merge(local.base, { firewall = merge(local.base.firewall, { wan_to_local = var.wan_services }) })
}
resource "dmz_config" "gw" {
  document       = yamlencode(local.doc)
  window_minutes = 5
}
output "plan_hash" { value = dmz_config.gw.plan_hash }
data "dmz_status" "box" {}
output "version" { value = data.dmz_status.box.version }
"""
TF_RC = """provider_installation {
  dev_overrides { "registry.opentofu.org/firewallers/dmz" = "/usr/bin" }
  direct {}
}
"""


def _tf(args, timeout=400):
    import subprocess
    env = dict(os.environ, TF_CLI_CONFIG_FILE=f"{TF_DIR}/tofurc", TF_IN_AUTOMATION="1", TF_INPUT="0", TF_DATA_DIR=f"{TF_DIR}/.data", NO_COLOR="1")
    try:
        cp = subprocess.run(["tofu", *args], cwd=TF_DIR, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


def ruleset_norm(txt):
    """A ruleset listing without what traffic changes: packet counters, and the dynamic meter sets (elements with an expiry, which
    tick every second and gain members with every new source)."""
    txt = re.sub(r"packets \d+ bytes \d+", "packets 0 bytes 0", txt)
    txt = re.sub(r"\s+# count \d+", "", txt)    # nft's member count on a dynamic set (run 260 P5 drifted on "# count 1")
    return re.sub(r"elements = \{[^}]*\bexpires\b[^}]*\}", "elements = { <dynamic> }", txt)


def _ruleset_sig():
    """The live ruleset without its packet counters and dynamic meter members."""
    import hashlib
    return hashlib.sha256(ruleset_norm(L.sh(["nft", "list", "ruleset"])[1]).encode()).hexdigest()


def _tf_vars(services):
    return ["-var", "wan_services=" + json.dumps(services)]


def _tf_stop():
    d = _TF.get("daemon")
    if d:
        d.terminate()
        try:
            d.wait(timeout=10)
        except Exception:  # noqa: BLE001
            d.kill()
        _TF["daemon"] = None
    L.sh("rm -f /run/dmz/dmzd.sock")


def d_tf_up(ctx):
    """TF.up: tofu and the provider are there, the daemon runs, `tofu apply` of the box's own document changes nothing and a second plan is empty."""
    if ctx.node != "hostc":
        return
    import subprocess
    t, d = ctx.t, ctx.dut
    if not shutil.which("tofu"):
        rc, out = L.sh(["pacman", "-S", "--needed", "--noconfirm", "opentofu"], timeout=600)
        t.rec("TF.tool", "PASS" if shutil.which("tofu") else "FAIL", f"opentofu installed with pacman: rc={rc}: {out[-160:]}")
    else:
        t.rec("TF.tool", "PASS", "tofu is on the node")
    prov = os.path.exists("/usr/bin/terraform-provider-dmz")
    t.rec("TF.provider", "PASS" if prov else "FAIL", "terraform-provider-dmz is installed from the build tarball" if prov else "no /usr/bin/terraform-provider-dmz: the build did not make it")
    if not shutil.which("tofu") or not prov:
        return
    os.makedirs(TF_DIR, exist_ok=True)
    import yaml  # the whole document, merged when the box has split (R-CFG-59)
    with open(f"{TF_DIR}/base.yml", "w") as fh:
        yaml.safe_dump(d.load(), fh, sort_keys=False)
    for name, text in (("main.tf", TF_MAIN), ("tofurc", TF_RC)):
        with open(f"{TF_DIR}/{name}", "w") as fh:
            fh.write(text)
    _tf_stop()
    _TF["daemon"] = subprocess.Popen([os.path.join(L.HOME_DIR, "bin", "dmzd"), "serve", "--no-resolv-conf", "--config", d.cfg_path], cwd=L.HOME_DIR, env=L.rig_env(),
                                     stdout=subprocess.DEVNULL, stderr=open("/tmp/dmzd-tf.log", "w"))
    up = L.eventually(lambda: os.path.exists("/run/dmz/dmzd.sock"), within=20, every=1)
    t.rec("TF.daemon", "PASS" if up else "FAIL", "dmzd serve answers on its socket" if up else "no socket (/tmp/dmzd-tf.log)")
    if not up:
        return
    # no `tofu init`: with a development override the provider is not in a registry and init says so (run 222); plan and apply work without it
    rc, out = _tf(["apply", "-auto-approve", "-input=false", *_tf_vars(["icmp"])])
    ok = rc == 0 and "Apply complete" in out
    t.rec("TF.base-apply", "PASS" if ok else "FAIL", f"tofu apply of the box's own document: rc={rc}: {out[-300:]}")
    # R-CLI-57: the first dmz_config apply puts the box under Terraform; a local edit is then refused until `dmzctl unmanage` (TF.release, in d_tf_down)
    t.rec("TF.managed", "PASS" if os.path.exists("/var/lib/dmz/managed") else "FAIL", "the first dmz_config apply wrote /var/lib/dmz/managed (R-CLI-57)")
    rc2, out2 = d.dmzctl(["fw", "forward", "rm", "--proto", "tcp", "--port", "65000"])
    t.rec("TF.refused", "PASS" if rc2 != 0 and "Terraform-managed" in out2 else "FAIL", f"a local edit is refused on a Terraform-managed box: rc={rc2}: {out2[-160:]}")
    rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *_tf_vars(["icmp"])])
    t.rec("TF.idempotent", "PASS" if rc == 0 else "FAIL", f"a second plan has no changes (exit 0): rc={rc}: {out[-200:]}")


def _tf_change(ctx, tid, services, must_show):
    t = ctx.t
    rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *_tf_vars(services)])
    t.rec(f"TF.{tid}.plan", "PASS" if rc == 2 and must_show in out else "FAIL", f"plan shows the change (exit 2, mentions {must_show!r}): rc={rc}: {out[-260:]}")
    rc, out = _tf(["apply", "-auto-approve", "-input=false", *_tf_vars(services)])
    t.rec(f"TF.{tid}.apply", "PASS" if rc == 0 and "Apply complete" in out else "FAIL", f"tofu apply wan_to_local={services}: rc={rc}: {out[-300:]}")
    rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *_tf_vars(services)])
    t.rec(f"TF.{tid}.settled", "PASS" if rc == 0 else "FAIL", f"nothing left to change after the apply: rc={rc}")


def d_tf_ssh(ctx):
    """TF.ssh: add ssh on the WAN through Terraform; the live ruleset has it."""
    if ctx.node != "hostc" or not _TF["daemon"]:
        return
    _tf_change(ctx, "ssh", ["icmp", "ssh"], "wan_to_local")
    rc, rules = L.sh(["nft", "list", "ruleset"])
    has = bool(re.search(r"tcp dport (22\b|\{[^}]*\b22\b)", rules))
    ctx.t.rec("TF.ssh.ruleset", "PASS" if has else "FAIL", "the live ruleset has an ssh rule" if has else "no tcp dport 22 rule in the live ruleset")


def w_tf_ssh(ctx):
    w = wan("hostc")
    ctx.t.rec("TF.ssh.reach", "PASS" if L.tcp_probe(w, 22) != "dropped" else "FAIL", f"tcp/22 on the WAN is no longer dropped: {L.tcp_probe(w, 22)}")
    ctx.t.rec("TF.ssh.icmp", "PASS" if L.ping_stats(w, 3)[1] == 3 else "FAIL", "ping still answered")


def d_tf_noicmp(ctx):
    """TF.bad / TF.noicmp: a document the box refuses is refused at plan time and changes nothing; then icmp is taken away."""
    if ctx.node != "hostc" or not _TF["daemon"]:
        return
    t = ctx.t
    before = _ruleset_sig()
    rc, out = _tf(["plan", "-input=false", *_tf_vars(["icmp", "telnet"])])
    t.rec("TF.bad.plan", "PASS" if rc != 0 else "FAIL", f"a document with an unknown service is refused at plan time: rc={rc}: {out[-300:]}")
    rc, out = _tf(["apply", "-auto-approve", "-input=false", *_tf_vars(["icmp", "telnet"])])
    t.rec("TF.bad.apply", "PASS" if rc != 0 and _ruleset_sig() == before else "FAIL", f"the refused apply changed nothing on the box (ruleset without its counters): rc={rc}")
    _tf_change(ctx, "noicmp", ["ssh"], "wan_to_local")


def w_tf_noicmp(ctx):
    w = wan("hostc")
    ctx.t.rec("TF.noicmp.icmp", "PASS" if L.ping_stats(w, 3)[1] == 0 else "FAIL", f"ping is no longer answered: {L.ping_stats(w, 3)}")
    ctx.t.rec("TF.noicmp.ssh", "PASS" if L.tcp_probe(w, 22) != "dropped" else "FAIL", "tcp/22 still reachable")


def d_tf_back(ctx):
    """TF.back: the way back, through Terraform."""
    if ctx.node != "hostc" or not _TF["daemon"]:
        return
    _tf_change(ctx, "back", ["icmp"], "wan_to_local")


def w_tf_back(ctx):
    w = wan("hostc")
    ctx.t.rec("TF.back.icmp", "PASS" if L.ping_stats(w, 3)[1] == 3 else "FAIL", "ping answered again")
    ctx.t.rec("TF.back.ssh", "PASS" if L.tcp_probe(w, 22) == "dropped" else "FAIL", "tcp/22 dropped again")


def d_tf_down(ctx):
    """TF.down: `tofu destroy` forgets the resource and leaves the box as configured; the daemon stops; the box is as the base block left it."""
    if ctx.node != "hostc":
        return
    t = ctx.t
    if _TF["daemon"]:
        rc, out = _tf(["destroy", "-auto-approve", "-input=false", *_tf_vars(["icmp"])])
        same = open(ctx.dut.cfg_path).read() != "" and "wan_to_local" in open(ctx.dut.cfg_path).read()
        t.rec("TF.down.destroy", "PASS" if rc == 0 and same else "FAIL", f"tofu destroy forgets the resource, the box keeps its document: rc={rc}: {out[-160:]}")
    _tf_stop()
    shutil.rmtree(TF_DIR, ignore_errors=True)
    # R-CLI-57, Q-WEB-7: Terraform keeps the box for good, so the rest of the phase (local edits: fw forward, addr add, dhcp, dns) needs it released: the designed way
    # back, run on the node as root. Done whether or not the block above passed.
    if os.path.exists("/var/lib/dmz/managed"):
        rc, out = _dmzctl_daemon(["unmanage", "--yes"])
        gone = not os.path.exists("/var/lib/dmz/managed")
        t.rec("TF.release", "PASS" if rc == 0 and gone else "FAIL", f"dmzctl unmanage --yes releases the box: rc={rc}, marker gone={gone}: {out[-160:]}")


def blocks():
    B = []
    B.append(Block("pending-clear", {"dut": d_pending_clear}, timeout=300))
    B.append(Block("apply", {"dut": b_apply, "wan": w_prep}, timeout=1500))
    B.append(Block("clients", {"client": b_clients}, timeout=300))
    B.append(Block("dhcp", {"client": b_dhcp}, timeout=600))
    B.append(Block("dns", {"client": b_dns}, timeout=300))
    B.append(Block("dns-history", {"dut": b_dns_history}, timeout=300))
    B.append(Block("j-set", {"dut": d_j_set}, timeout=900))
    B.append(Block("j-query", {"client": c_j_query}, timeout=300))
    B.append(Block("j-lease", {"client": c_j_lease}, timeout=120))
    B.append(Block("j-sync", {"dut": d_j_sync}, timeout=120))
    B.append(Block("j-lease-check", {"client": c_j_lease_check}, timeout=120))
    B.append(Block("j-unsync", {"dut": d_j_unsync}, timeout=120))
    B.append(Block("j-lease-gone", {"client": c_j_lease_gone}, timeout=120))
    B.append(Block("j-live-add", {"dut": d_j_live_add}, timeout=180))
    B.append(Block("j-live-q1", {"client": c_j_live_q1}, timeout=120))
    B.append(Block("j-live-rm", {"dut": d_j_live_rm}, timeout=180))
    B.append(Block("j-live-q2", {"client": c_j_live_q2}, timeout=120))
    B.append(Block("j-bad", {"dut": d_j_bad}, timeout=120))
    B.append(Block("j-bad-q", {"client": c_j_bad_q}, timeout=120))
    B.append(Block("j-bad-restore", {"dut": d_j_bad_restore}, timeout=120))
    B.append(Block("j-obs", {"dut": d_j_obs}, timeout=120))
    B.append(Block("j-crash", {"dut": d_j_crash}, timeout=300))
    B.append(Block("j-restore", {"dut": d_j_restore, "client": c_j_clean}, timeout=900))
    B.append(Block("lanfw", {"client": b_lanfw, "wan": b_lanfw}, timeout=300))
    B.append(Block("nat", {"client": b_nat}, timeout=300))
    B.append(Block("wan", {"wan": b_wan}, timeout=1500))
    B.append(Block("cross", {"client": b_cross}, timeout=120))
    B.append(Block("perf", {"client": c_perf}, timeout=300))
    B.append(Block("f13-pre", {"dut": b_f13_dut}))
    B.append(Block("f13-send", {"wan": b_f13_wan}))
    B.append(Block("f13-check", {"dut": b_f13_check}))
    B.append(Block("g2", {"dut": b_g2_dut, "wan": b_g2_wan}))
    B.append(Block("inspect", {"dut": b_inspect}, timeout=900))
    B.append(Block("monitor", {"dut": b_monitor}))
    B.append(Block("conn-kill", {"dut": b_conn_kill, "client": b_conn_kill}, timeout=180))
    B += mut("nflog", d_nflog_set, None, None, None)
    B.append(Block("nflog-probe", {"dut": x_nflog, "wan": x_nflog}, timeout=120))
    B.append(Block("nflog-restore", {"dut": d_nflog_restore}, timeout=900))
    B.append(Block("monitor-persist", {"dut": b_monitor_persist}, timeout=900))
    B.append(Block("daemon-path", {"dut": b_daemon_path}, timeout=600))
    B.append(Block("unit", {"dut": b_unit}, timeout=300))
    B.append(Block("api-lan-start", {"dut": d_api_start}, timeout=120))
    B.append(Block("api-lan-closed", {"client": c_api_closed, "wan": w_api_closed}, timeout=120))
    B.append(Block("api-lan-open", {"dut": d_api_open}, timeout=900))
    B.append(Block("api-lan-probe", {"client": c_api_open, "wan": w_api_open}, timeout=120))
    B.append(Block("api-lan-end", {"dut": d_api_end}, timeout=900))
    B.append(Block("diag", {"dut": b_diag}, timeout=300))
    B.append(Block("tf-up", {"dut": d_tf_up}, timeout=1200))
    B += mut("tf-ssh", d_tf_ssh, None, w_tf_ssh, None, timeout=900)
    B += mut("tf-noicmp", d_tf_noicmp, None, w_tf_noicmp, None, timeout=900)
    B += mut("tf-back", d_tf_back, None, w_tf_back, None, timeout=900)
    B.append(Block("tf-down", {"dut": d_tf_down}, timeout=300))
    B.append(Block("restart", {"dut": b_restart}, timeout=300))
    B.append(Block("restart-check", {"client": c_flow_alive}))
    B += mut("fwd-add", d_forwards_add, None, w_forwards_open)
    B += mut("fwd-rm", d_forwards_rm, None, w_forwards_closed)
    B += mut("alias", d_alias, None, w_alias)
    B += mut("snat", d_snat, c_snat)
    B += mut("snat-rm", d_snat_rm, c_snat_rm, w_alias_gone)
    B += mut("lan2", d_lan2, c_lan2)
    B += mut("lan2-rm", d_lan2_rm)
    B += mut("wan-ssh", d_wan_ssh_closed, None, w_wan_ssh_closed, d_wan_ssh_logged)
    B += mut("flowtable", d_flowtable, c_flowtable, None, d_flowtable_check)
    B.append(Block("flow-stop", {"client": c_flow_stop}))
    B += mut("deny", d_deny, c_deny, None, d_deny_check)
    B += mut("nodns", d_nodns, c_nodns, None, d_nodns_check)
    B += mut("nodhcp", d_nodhcp, c_nodhcp, None, d_nodhcp_check)
    B += mut("reserve", d_reserve, c_reserve)
    B += mut("nodnsd", d_nodnsd, c_nodnsd, None, d_nodnsd_check)
    B += mut("restore", d_restore)
    B.append(Block("c6", {"dut": d_c6}, timeout=900))
    B.append(Block("d9", {"dut": d_d9}, timeout=900))
    B.append(Block("d1-set", {"dut": d_d1_set}, timeout=900))
    B.append(Block("d1-probe", {"client": c_d1_probe}, timeout=120))
    B.append(Block("d1-restore", {"dut": d_d1_restore}, timeout=900))
    B.append(Block("flood", {"client": c_flood}, timeout=300))
    B.append(Block("flood-check", {"dut": d_flood_check}))
    B.append(Block("soak", {"dut": d_soak, "client": c_soak}, timeout=soak_secs() + 900))
    return B
