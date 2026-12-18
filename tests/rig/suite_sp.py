#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase SP (name `split`): split-ha with firewall.publish on rig-1 (Q-FW-20, Q-HA-48; R-FW-47 to R-FW-49, R-SPLIT-3 to R-SPLIT-6). The bed's scenario S2 is the same story on VMs.

hosta owns slice a (LAN VIP 192.168.17.1, WAN VIP 10.77.5.170), hostb slice b (192.168.17.2, 10.77.5.168). cli1 is a client of slice a and the web server of
app.example.org; cli3, rig 1's second client, is a client of slice b and the server of shop.example.org. cliw is the visitor on the WAN side. Ids are `SP.<id>`.

THE SIDE PATH. In split-ha a node has no IPv4 address of its own on the WAN (R-SPLIT-12), so a node that carries no slice has no IPv4 there at all, and on this rig the WAN NIC is
also the CI runner's path. Before the apply each firewall therefore gets `rigmg0`, a macvlan on ens18 with a spare address, and policy rules (local traffic only) that send the
runner's, the coordinator's and the log shipper's traffic through it. dmzd knows nothing of it, and nothing that is tested uses it. The rollback script removes it.
"""
import json
import os
import re
import time

import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli3", "cli1": "hosta", "cli3": "hostb"}
NS = L.NETNS
MGMT = {"hosta": L.SPARES[0], "hostb": L.SPARES[1]}
VIP_A, VIP_B = L.VIP_WAN, L.SPARES[2]
LAN_A, LAN_B = "192.168.17.1", "192.168.17.2"
SRV = {"cli1": "192.168.17.50", "cli3": "192.168.17.51"}
MAC = {"cli1": rigcfg.RESERVED_MAC, "cli3": "02:00:00:cc:00:03"}
APP, SHOP, NEW = "app.example.org", "shop.example.org", "new.example.org"
ACME = "/.well-known/acme-challenge/tok"
SECRET = "righa-17"
UNIT = "dmz-publish.service"
MGMT_SH = f"{L.STATE}/mgmt.sh"
KEEPER = """#!/bin/sh
# Written by tests/rig/suite_sp.py: the rig's own path to CI while a split-ha node has no IPv4 address on its WAN. Idempotent: networkd drops rules it does not know when it restarts.
while :; do
    [ -e /sys/class/net/rigmg0 ] || ip link add rigmg0 link ens18 address {mac} type macvlan mode bridge
    sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 net.ipv6.conf.rigmg0.disable_ipv6=1
    ip link set rigmg0 up
    ip addr show dev rigmg0 | grep -q 'inet {ip}/' || {{ ip addr add {ip}/32 dev rigmg0; arping -U -c 2 -I rigmg0 {ip} >/dev/null 2>&1; }}
    ip route replace 10.77.5.0/24 dev rigmg0 src {ip} table 166
    ip route replace default via {gw} dev rigmg0 src {ip} table 166
    have=$(ip rule show pref 90; ip rule show pref 91)
    for to in 10.77.0.156 10.77.1.250 172.16.77.0/24; do
        case "$have" in *"to $to "*) ;; *) ip rule add pref 90 iif lo to $to lookup 166 ;; esac
    done
    case "$have" in *"to {coord} "*) ;; *) ip rule add pref 90 iif lo to {coord} ipproto tcp dport 7788 lookup 166 ;; esac
    case "$have" in *"from {ip} "*) ;; *) ip rule add pref 91 from {ip} lookup 166 ;; esac
    sleep 1
done
"""


def side_mac(ip):
    """One MAC per node for its side path: the generated one was the same on both nodes, so replies for hostb reached hosta and a lookup timed out (run 1802)."""
    return "02:00:" + ":".join(f"{int(x):02x}" for x in ip.split("."))


# the published servers: https and http on the client, each answer names the client and the path
SERVER = r"""import socket, ssl, subprocess, sys, threading
ME, IP, D = sys.argv[1:4]
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '9', '-subj', '/CN=' + ME,
                '-keyout', D + '/k.pem', '-out', D + '/c.pem'], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(D + '/c.pem', D + '/k.pem')
def one(c, tls):
    try:
        if tls:
            c = ctx.wrap_socket(c, server_side=True)
        while True:
            d = c.recv(4096)
            if not d:
                return
            if d.startswith(b'GET '):
                body = (ME + (' tls ' if tls else ' plain ') + d.split()[1].decode()).encode()
                c.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
                return
            c.sendall(d)
    except Exception:
        pass
    finally:
        c.close()
def serve(port, tls):
    s = socket.create_server((IP, port), backlog=128)
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c, tls), daemon=True).start()
for port, tls in ((443, True), (80, False), (8080, False)):
    threading.Thread(target=serve, args=(port, tls)).start()
"""

# a TLS connection that says something twice a second, for the reload
HOLD = r"""import socket, ssl, sys, time
c = ssl._create_unverified_context().wrap_socket(socket.create_connection((sys.argv[1], 443), 5), server_hostname=sys.argv[2])
c.settimeout(5)
n, end = 0, time.time() + float(sys.argv[3])
try:
    while time.time() < end:
        c.sendall(b'ping')
        assert c.recv(99) == b'ping'
        n += 1
        time.sleep(0.5)
    print('held', n)
except Exception as e:
    print('lost after', n, repr(e))
"""


def split_doc(node, macs):
    """The VIP pair's document (rigcfg.ha) as split-ha: networks in place of node addresses, two slices, one published name on each."""
    cfg = rigcfg.ha(node, macs)
    cfg["wan"].pop("address")
    cfg["wan"]["network"] = L.NET["client_net"]["cidr"]
    lan = cfg["lan"]
    lan.pop("address")
    lan["network"] = "192.168.17.0/24"
    lan["dhcp"]["reservations"] = [{"hostname": n, "mac": MAC[n], "ip": SRV[n]} for n in SRV]
    ha = cfg["ha"]
    for k in ("vip", "preempt"):
        ha.pop(k)
    ha["mode"] = "split"
    nic = lan["name"]
    ha["slices"] = [{"name": "a", "owner": "primary", "lan": {nic: LAN_A + "/24"}, "wan": VIP_A + "/24", "ranges": {nic: "192.168.17.100 - 192.168.17.149"}, "reservations": [SRV["cli1"]]},
                    {"name": "b", "owner": "secondary", "lan": {nic: LAN_B + "/24"}, "wan": VIP_B + "/24", "ranges": {nic: "192.168.17.150 - 192.168.17.199"}, "reservations": [SRV["cli3"]]}]
    fw = cfg["firewall"]
    for k in ("port_forwards", "snat"):
        fw.pop(k, None)
    fw["publish"] = [{"wan_ip": VIP_A, "hosts": [{"name": APP, "to": SRV["cli1"]}, {"name": "*.media.example.org", "to": SRV["cli3"]}]},
                     {"wan_ip": VIP_B, "hosts": [{"name": SHOP, "to": SRV["cli3"], "acme_port": 80}]}]
    return cfg


def carried(d):
    """{slice: carried here} from `dmzctl ha status`."""
    _, out = d.dmzctl(["ha", "status"])
    return {m.group(1): "carried here" in m.group(0) for m in re.finditer(r"^  ([ab])\s+owner .*$", out, re.M)}


def wait_slices(d, want, within):
    t0 = time.time()
    got = {}
    while time.time() - t0 < within:
        got = carried(d)
        if got == want:
            break
        time.sleep(2)
    return got, time.time() - t0


def get(host, vip, path="/", scheme="https", opt=""):
    port = 443 if scheme == "https" else 80
    rc, out = L.sh(f"curl -sk -m 6 {opt} --resolve {host}:{port}:{vip} -w ' [%{{http_code}} %{{redirect_url}}]' {scheme}://{host}{path}")
    return rc, out.strip()


# ------------------------------------------------------------------ the firewalls
def sp_side(ctx):
    """The dead-man timer, then the side path; CI must answer through it before anything else is touched."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    with open(MGMT_SH, "w") as fh:
        fh.write(KEEPER.format(ip=MGMT[ctx.node], mac=side_mac(MGMT[ctx.node]), gw=L.GATEWAY, coord=L.COORD_HOST))
    os.chmod(MGMT_SH, 0o755)
    L.systemd_run("rig-mgmt", MGMT_SH, restart=True)
    ok = L.eventually(lambda: f"src {MGMT[ctx.node]}" in L.sh("ip -4 route get 10.77.0.156")[1] and L.reach_forgejo()[0], within=20)
    if not t.rec("side-path", "PASS" if ok else "FAIL", f"{ctx.node}: CI answers through rigmg0 ({MGMT[ctx.node]}): {L.sh('ip -4 route get 10.77.0.156')[1].splitlines()[:1]}"):
        ctx.broken = True


def sp_apply(ctx):
    t, d = ctx.t, ctx.dut
    if ctx.broken:
        return
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)
    for p, s in (("/etc/dmz/ha/vrrp.secret", SECRET), (rigcfg.SYNC_KEY_FILE, rigcfg.SYNC_KEY)):
        with open(p, "w") as fh:
            fh.write(s + "\n")
        os.chmod(p, 0o600)
    had = L.sh("command -v haproxy")[0] == 0
    rc, out = d.apply(split_doc(ctx.node, {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}), "apply")
    t.rec("package", "PASS" if L.sh("command -v haproxy")[0] == 0 else "FAIL", f"{ctx.node}: haproxy {'was there before' if had else 'was installed by the apply'}: {L.sh('haproxy -v')[1].splitlines()[:1]}")
    if rc:
        ctx.broken = True
        return
    t.rec("no-warning", "PASS" if "did not start" not in out else "FAIL", f"{ctx.node}: the apply says nothing of a proxy that did not start")


def sp_up(ctx):
    t, d = ctx.t, ctx.dut
    if ctx.broken:
        return
    mine = {"a": ctx.node == "hosta", "b": ctx.node == "hostb"}
    got, secs = wait_slices(d, mine, 360)          # a node that came up first carries both until the peer's hold-down ends (R-SPLIT-5)
    if not t.rec("slices", "PASS" if got == mine else "FAIL", f"{ctx.node} carries {got} (want {mine}) after {secs:.0f}s"):
        ctx.broken = True
    _, a = L.sh("ip -4 -br addr show dev ens18")
    vip, other = (VIP_A, VIP_B) if ctx.node == "hosta" else (VIP_B, VIP_A)
    t.rec("no-node-address", "PASS" if vip in a and other not in a and L.ip_of(ctx.node) not in a else "FAIL", f"{ctx.node}: ens18 holds its slice's WAN VIP only (R-SPLIT-12): {a}")
    _, u = L.sh("systemctl is-active dmz-publish.socket dmz-publish.service; ss -Hltn | awk '{print $4}' | grep -E '^10\\.77\\.5\\.(170|168):' | sort | tr '\\n' ' '")
    want = ["active", "active"] + sorted([f"{VIP_A}:443", f"{VIP_B}:443", f"{VIP_B}:80"])
    t.rec("listens", "PASS" if u.split()[:2] + sorted(u.split()[2:]) == want else "FAIL", f"{ctx.node}: both slices' addresses, held or not (R-FW-47): {u.split()}")
    _, c = L.sh("for p in $(pgrep -x haproxy); do grep -E '^(Uid|CapEff|CapBnd)' /proc/$p/status; done; sysctl -n net.ipv4.ip_nonlocal_bind")
    w = c.split()
    n = w.count("Uid:")
    t.rec("no-privilege", "PASS" if n and w.count("61100") == 4 * n and w.count("0" * 16) == 2 * n and w[-1] == "0" else "FAIL", f"{ctx.node}: {n} processes as user 61100 without capabilities, ip_nonlocal_bind {w[-1]} (R-FW-48)")


def sp_contained(ctx):
    """R-FW-48: what a taken-over proxy could reach; the same connections as root are the control."""
    if ctx.broken:
        return
    peer = L.ip_of("hostb" if ctx.node == "hosta" else "hosta", "ens20")
    want = {f"{SRV['cli1']}:443": True, f"{SRV['cli3']}:80": True, f"{SRV['cli1']}:8080": False, f"{SRV['cli3']}:8080": False, f"{peer}:22": False, "127.0.0.1:22": False, f"{L.COORD_HOST}:8081": False}

    def probe(prefix):
        return {k: L.sh(f"timeout 3 {prefix} bash -c 'exec 3<>/dev/tcp/{k.replace(':', '/')}'")[0] == 0 for k in want}
    got, root = probe("setpriv --reuid 61100 --regid 61100 --clear-groups"), probe("")
    ctx.t.rec("contained", "PASS" if got == want and all(root[k] for k in want if ":22" not in k) else "FAIL", f"{ctx.node}: as the proxy's user {got}; as root {root}")


# ------------------------------------------------------------------ the clients (and published servers)
def sp_client(ctx):
    t, me = ctx.t, ctx.node
    c = ctx.cli = L.Client(me, t)
    t.run("client.ns", c.setup_ns)
    ls, secs = L.lease_retry("ens19", MAC[me], hostname=me, ns=NS, total=240)
    c.lease = ls
    c.configure(ls)
    gw = LAN_A if me == "cli1" else LAN_B
    t.rec("client.lease", "PASS" if ls.ip == SRV[me] and ls.router and ls.router[0] == gw else "FAIL", f"{me} got {ls.ip} with gateway {ls.router} after {secs:.0f}s (want {SRV[me]} and its slice's VIP {gw}, R-SPLIT-3)")
    dr = f"{L.STATE}/sp"
    os.makedirs(dr, mode=0o700, exist_ok=True)
    with open(f"{dr}/srv.py", "w") as fh:
        fh.write(SERVER)
    ok, out = L.systemd_run("rig-sp-srv", f"python3 {dr}/srv.py {me} {ls.ip} {dr}", ns=NS)
    t.rec("client.server", "PASS" if ok else "FAIL", f"{me} serves 443, 80 and 8080 on {ls.ip}: {out[:120]}")


def sp_snat(ctx):
    """R-SPLIT-6: what each slice's client looks like from the WAN side (the coordinator's web service says who asked)."""
    want = VIP_A if ctx.node == "cli1" else VIP_B
    _, out = L.sh(f"python3 -c \"import socket; s=socket.create_connection(('{L.COORD_HOST}',8081),5); print(s.getsockname()[0])\"; true", ns=NS)
    js = L.http_json(L.COORD_HOST, 8081, ns=NS) or {}
    ctx.t.rec("snat", "PASS" if want in json.dumps(js) else "FAIL", f"{ctx.node} ({out.strip()}) leaves as {want}: the service answered {json.dumps(js)[:160]}")


# ------------------------------------------------------------------ the visitor
def sp_visit(ctx):
    t = ctx.t
    for tid, host, vip, want in (("name-a", APP, VIP_A, "cli1 tls"), ("wildcard", "x.y.media.example.org", VIP_A, "cli3 tls"), ("name-b", SHOP, VIP_B, "cli3 tls")):
        rc, out = get(host, vip)
        t.rec(tid, "PASS" if rc == 0 and out.startswith(want) else "FAIL", f"https {host} on {vip}: {out}")
    for tid, host, vip in (("unknown-name", "nope.example.org", VIP_A), ("other-address", SHOP, VIP_A)):
        rc, out = get(host, vip)
        t.rec(tid, "PASS" if rc == 35 and "cli" not in out else "FAIL", f"https {host} on {vip} is closed: curl rc {rc} {out}")
    rc, out = L.sh(f"curl -sk -m 6 https://{VIP_A}/")
    t.rec("no-name", "PASS" if rc == 35 else "FAIL", f"no server name is closed: curl rc {rc} {out[:80]}")
    _, out = get(SHOP, VIP_B, ACME, "http")
    t.rec("acme", "PASS" if out.startswith("cli3 plain " + ACME) and "[200" in out else "FAIL", out)
    _, out = get(SHOP, VIP_B, "/login", "http")
    t.rec("http-redirects", "PASS" if f"[301 https://{SHOP}/login]" in out and "cli3" not in out else "FAIL", out)
    _, out = get("nope.example.org", VIP_B, ACME, "http")
    t.rec("http-unknown", "PASS" if "[404" in out and "cli3" not in out else "FAIL", out)
    rc, out = get(APP, VIP_A, ACME, "http")
    t.rec("http-closed", "PASS" if rc and "cli1" not in out else "FAIL", f"no acme_port on {VIP_A}: port 80 is closed, curl rc {rc}")


def sp_hold_start(ctx):
    with open(f"{L.STATE}/sp-hold.py", "w") as fh:
        fh.write(HOLD)
    L.sh(f"rm -f {L.STATE}/sp-hold.log; systemd-run --unit=rig-sp-hold --collect sh -c 'python3 {L.STATE}/sp-hold.py {VIP_A} {APP} 90 > {L.STATE}/sp-hold.log 2>&1'")
    time.sleep(2)


def sp_reload(ctx):
    """hosta gets one more name: only a reload."""
    if ctx.broken:
        return
    d = ctx.dut
    _, p0 = L.sh(f"systemctl show {UNIT} -p MainPID")
    doc = d.load()
    doc["firewall"]["publish"][0]["hosts"].append({"name": NEW, "to": SRV["cli1"]})
    rc, out = d.apply(doc, "reload")
    _, p1 = L.sh(f"systemctl show {UNIT} -p MainPID")
    ctx.t.rec("reload", "PASS" if rc == 0 and p0 == p1 and "reload publish" in out and "restart publish" not in out else "FAIL", f"a new name reloads the proxy: {p0} -> {p1}")


def sp_hold_end(ctx):
    rc, out = get(NEW, VIP_A)
    ctx.t.rec("reload.name", "PASS" if rc == 0 and out.startswith("cli1 tls") else "FAIL", f"the new name answers: {out}")
    L.eventually(lambda: L.sh("systemctl is-active rig-sp-hold")[1] != "active", within=100)
    _, h = L.sh(f"cat {L.STATE}/sp-hold.log")
    ctx.t.rec("reload.connection", "PASS" if h.startswith("held") else "FAIL", f"the connection open during the reload: {h[-200:]}")


def sp_kill(ctx):
    if ctx.broken:
        return
    before = carried(ctx.dut)
    L.sh("pkill -9 -x haproxy")
    ok = L.eventually(lambda: L.sh(f"systemctl is-active {UNIT}")[1] == "active" and L.sh("pgrep -x haproxy")[0] == 0, within=20, every=0.5)
    after = carried(ctx.dut)
    ctx.t.rec("killed", "PASS" if ok and after == before else "FAIL", f"{ctx.node}: kill -9, the proxy runs again and the slices did not move ({before} -> {after})")


def sp_watch(ctx):
    """cliw asks for both names again and again across hosta's failover and tells hosta when to stop its guard."""
    t = ctx.t
    log = {APP: [], SHOP: []}
    t0 = time.time()
    said = False
    while time.time() - t0 < 60:
        for host, vip in ((APP, VIP_A), (SHOP, VIP_B)):
            s = time.time()
            rc, out = get(host, vip, opt="--connect-timeout 1")
            log[host].append((s - t0, rc == 0 and " tls " in out))
        if not said and time.time() - t0 > 8:
            ctx.sy.put("sp.go", "1")
            said = True
        time.sleep(0.1)

    def longest(rows):
        worst, last = 0.0, rows[0][0] if rows else 0.0
        for s, ok in rows:
            if ok:
                worst, last = max(worst, s - last), s
        return max(worst, rows[-1][0] - last) if rows else 999.0
    a, b = longest(log[APP]), longest(log[SHOP])
    moved = any(not ok for _, ok in log[APP])
    t.rec("failover.a", "PASS" if a < 10 and log[APP][-1][1] else "FAIL", f"{APP} (slice a, hosta's guard stopped): longest time without an answer {a:.1f}s, {len(log[APP])} requests, {sum(not ok for _, ok in log[APP])} failed" + ("" if moved else " (none failed)"))
    t.rec("failover.b", "PASS" if b < 3 and all(ok for _, ok in log[SHOP]) else "FAIL", f"{SHOP} (slice b, not moved): longest gap {b:.1f}s, {sum(not ok for _, ok in log[SHOP])} of {len(log[SHOP])} failed")


def sp_fail_hosta(ctx):
    if ctx.broken:
        return
    ctx.sy.get("sp.go", timeout=60)
    L.sh("systemctl stop dmz-ha-guard.service")
    time.sleep(5)
    _, a = L.sh("ip -4 -br addr show dev ens18")
    ok, o = L.reach_forgejo()
    ctx.t.rec("failover.empty-node", "PASS" if "10.77.5." not in a and ok else "FAIL", f"hosta holds no IPv4 address on its WAN ({a or 'none'}) and CI still answers through the side path ({o})")
    _, u = L.sh("systemctl is-active dmz-publish.socket dmz-publish.service; ss -Hltn | grep -cE '10\\.77\\.5\\.(170|168):'")
    ctx.t.rec("failover.still-listens", "PASS" if u.split() == ["active", "active", "3"] else "FAIL", f"hosta's proxy keeps listening on addresses it no longer holds: {u.split()}")


def sp_fail_hostb(ctx):
    if ctx.broken:
        return
    q = f"systemctl show {UNIT} -p MainPID -p NRestarts -p ActiveEnterTimestampMonotonic"
    _, p0 = L.sh(q)
    got, secs = wait_slices(ctx.dut, {"a": True, "b": True}, 60)
    _, p1 = L.sh(q)
    ctx.t.rec("failover.slices", "PASS" if got == {"a": True, "b": True} else "FAIL", f"hostb carries {got} after {secs:.0f}s")
    ctx.t.rec("failover.no-restart", "PASS" if p0 == p1 else "FAIL", f"hostb's proxy was not restarted or reloaded for it: {' '.join(p1.split())}")


def sp_back(ctx):
    """hosta's guard starts again; slice a returns after the 300 s hold-down (R-SPLIT-5)."""
    if ctx.broken:
        return
    if ctx.node == "hosta":
        L.sh("systemctl start dmz-ha-guard.service")
        t0 = time.time()
        time.sleep(60)
        early = carried(ctx.dut)
        got, _ = wait_slices(ctx.dut, {"a": True, "b": False}, 330)
        secs = time.time() - t0
        ctx.t.rec("failback", "PASS" if got == {"a": True, "b": False} and not early.get("a") and secs > 280 else "FAIL", f"slice a is back on hosta {secs:.0f}s after its guard started (hold-down 300 s); after 60 s it was {early}")


def sp_remove(ctx):
    """The key goes: ports closed, nothing left."""
    if ctx.broken:
        return
    doc = ctx.dut.load()
    doc["firewall"].pop("publish")
    rc, _ = ctx.dut.apply(doc, "remove")
    _, u = L.sh("ls /etc/systemd/system /etc/haproxy | grep -E 'dmz-publish|dmzd.cfg'; pgrep -x haproxy; ss -Hltn | grep -E '10\\.77\\.5\\.(170|168):'; nft list ruleset | grep -c 61100")
    ctx.t.rec("removed", "PASS" if rc == 0 and u.split() == ["0"] else "FAIL", f"{ctx.node}: left behind: {u.split()}")


def sp_gone(ctx):
    rc, out = get(APP, VIP_A)
    ctx.t.rec("removed.closed", "PASS" if rc and "cli1" not in out else "FAIL", f"{APP} no longer answers: curl rc {rc}")


def both(fn):
    return {"hosta": fn, "hostb": fn}


def blocks():
    return [Block("side", both(sp_side), 300),
            Block("apply", both(sp_apply), 1500),
            Block("up", both(sp_up), 480),
            Block("clients", {"cli1": sp_client, "cli3": sp_client}, 420),
            Block("contained", both(sp_contained), 120),
            Block("snat", {"cli1": sp_snat, "cli3": sp_snat}, 60),
            Block("visit", {"cliw": sp_visit}, 180),
            Block("hold", {"cliw": sp_hold_start}, 60),
            Block("reload", {"hosta": sp_reload}, 300),
            Block("held", {"cliw": sp_hold_end}, 180),
            Block("kill", both(sp_kill), 60),
            Block("failover", {"cliw": sp_watch, "hosta": sp_fail_hosta, "hostb": sp_fail_hostb}, 180),
            Block("failback", {"hosta": sp_back}, 480),
            Block("again", {"cliw": sp_visit_again}, 60),
            Block("remove", both(sp_remove), 600),
            Block("gone", {"cliw": sp_gone}, 60)]


def sp_visit_again(ctx):
    for tid, host, vip, want in (("after.a", APP, VIP_A, "cli1 tls"), ("after.b", SHOP, VIP_B, "cli3 tls")):
        rc, out = get(host, vip)
        ctx.t.rec(tid, "PASS" if rc == 0 and out.startswith(want) else "FAIL", f"after the failback, {host}: {out}")


def cleanup(node, t):
    if node in ("hosta", "hostb"):
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
            t.rec("cleanup.side-path", "PASS" if not os.path.exists("/sys/class/net/rigmg0") and "166" not in L.sh("ip rule show")[1] else "FAIL", f"{node}: rigmg0 and its rules are gone")
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node in ("cli1", "cli3"):
        L.stop_unit("rig-sp-srv")
        L.sh(f"rm -rf {L.STATE}/sp")
        c = L.Client(node, t)
        c.teardown_ns()
        if node == "cli1":
            t.run("cleanup.restored", c.restored)
        else:       # cli3 has no static address on isonet1 (docs/ci/RIG-NETWORK.md)
            t.rec("cleanup.restored", "PASS" if os.path.exists("/sys/class/net/ens19") else "FAIL", "cli3: ens19 is back in the main namespace")
    else:
        L.stop_unit("rig-sp-hold")
        L.sh(f"rm -f {L.STATE}/sp-hold.py {L.STATE}/sp-hold.log")
        t.skip("cleanup", "cliw keeps the coordinator until the last phase")
    return t.done()
