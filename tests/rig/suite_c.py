#!/usr/bin/env python3
"""Phase C: VPN. cli1 <-wg-> hosta and cli2 <-wg-> hostc as road warriors (enrolled with `dmz-client`, approved
with `dmzctl vpn request`), cliw as a second peer of hosta (client isolation, internet egress), then a
site-to-site tunnel hosta <-> hostc with cli1 and cli2 as the LAN hosts behind each end. Ids are `C.<id>`.

Covers TEST-PLAN K1-K13: K10 is BGP against a bird fixture on cliw, K13 a second isolated tunnel (tests/rig/birdfix.py).
"""
import contextlib
import copy
import json
import os
import re
import time

import birdfix
import dhcpc
import rigcfg
import suitelib as L
from suite_a import INFO, NS, WEB, dut_of, info, jfield, wan
from suitelib import Block

PARTNERS = {"hosta": "cli1", "cli1": "hosta", "hostc": "cli2", "cli2": "hostc"}
DIR = f"{L.STATE}/dmzclient"
TUN = "wgr0"
EXT = L.SPARES[3]                # an alias on cli2's ens18: the "internet" target for the egress tests. Not cli2's own
                                 # address: cliw routes EXT through its tunnel, and the coordinator must keep reaching cli2
PEERS = {"cli1": "hosta", "cli2": "hostc", "cliw": "hosta"}       # who enrols where
CLIENT_BIN = [os.path.join(L.HOME_DIR, "bin", "dmz-client"), "--dir", DIR]


def client_cmd(*args):
    return L.sh(L.client_argv() + ["--dir", DIR] + list(args), timeout=60)


def wg_handshake(iface=None, within=8):
    """True once the tunnel (default: the current TUN) has a handshake within `within` seconds."""
    iface = iface or TUN
    end = time.time() + within
    while time.time() < end:
        rc, out = L.sh(f"wg show {iface} latest-handshakes")
        if rc == 0 and any(int(x.split()[-1] or 0) > 0 for x in out.splitlines() if x.strip()):
            return True
        time.sleep(0.5)
    return False


@contextlib.contextmanager
def using(dir_, tun):
    """Run the client/admin helpers above for another tunnel (another dmz-client state dir and interface name)."""
    global DIR, TUN
    old = DIR, TUN
    DIR, TUN = dir_, tun
    try:
        yield
    finally:
        DIR, TUN = old


# ============================================================ DUT
def d_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19")}
    base = rigcfg.base(ctx.node, macs)
    cfg = ctx.data["base"] = rigcfg.vpn(base, ctx.node)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")
    if m and m.group(1) != "0":
        L.print_changes(out)
    # K1
    rc, out = d.dmzctl(["vpn", "status"])
    t.rec("K1.status", "PASS" if rc == 0 else "FAIL", out[-160:].replace("\n", " | "))
    rc, out = d.dmzctl(["vpn", "map"])
    t.rec("K1.map", "PASS" if rc == 0 and "wgr0" in out else "FAIL", out[-160:].replace("\n", " | "))
    st = L.sh("systemctl is-active 'dmz-vpn@*'")[1]
    t.rec("K1.unit", "PASS" if "active" in st and "failed" not in st else "FAIL", f"dmz-vpn units: {st.split()}")
    rc, out = L.sh("ip netns list")
    t.rec("K1.netns", "PASS" if "remote" in out else "FAIL", f"namespaces: {out.split()}")
    rc, out = L.sh("ip netns exec remote nft list ruleset")
    t.rec("K1.nft", "PASS" if rc == 0 and "wgr0" in out else "FAIL", "in-namespace ruleset mentions the tunnel")
    rc, out = L.sh("ip netns exec remote wg show wgr0")
    t.rec("K1.wg", "PASS" if rc == 0 and "listening port: 51820" in out else "FAIL", out.replace("\n", " | ")[:160])
    rs = L.sh("nft list table inet dmz")[1]
    t.rec("K12.rule", "PASS" if re.search(r"udp dport (\{ )?51820", rs) else "FAIL", "udp/51820 is accepted on the WAN in the ruleset")


def w_prep(ctx):
    t = ctx.t
    os.makedirs(DIR, exist_ok=True)
    t.rec("tools.cliw", "PASS" if L.sh("command -v wg && command -v wg-quick")[0] == 0 else "FAIL", "wireguard-tools on cliw")


def w_k12(ctx):
    t = ctx.t
    for dn in ("hosta", "hostc"):
        w = wan(dn)
        t.rec(f"{dn}.K12.tcp", "PASS" if L.tcp_probe(w, 51820) == "dropped" else "FAIL", "tcp/51820 is not open")
        rc, out = L.sh(f"nmap -sU -Pn -n -p 51820,51821,51822 --max-retries 1 {w}", timeout=120)
        states = dict(re.findall(r"^(\d+)/udp\s+(\S+)", out, re.M))
        # WireGuard never answers an unauthenticated packet, so an open port and a silent drop look the same to a
        # scan ("open|filtered"). What a scan can prove: nothing answers (no "open", no ICMP "closed") and tcp is shut;
        # that the port is really open is proved by the handshakes in the enrol block and by K12.rule on the firewall.
        t.rec(f"{dn}.K12.udp", "PASS" if states and all(v == "open|filtered" for v in states.values()) else "FAIL",
              f"udp scan: {states}")


# ============================================================ clients
def c_clients(ctx):
    t, i = ctx.t, info(ctx)
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    with L.in_ns(NS):
        lease = dhcpc.discover_request("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
    c.lease = lease
    c.configure(lease)
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name {i['client']} "
                            f"--bind {lease.ip} --http 80 --tcp 9000 --udp 5353 --hold 9002", ns=NS)
    t.rec("svc.client", "PASS" if ok and lease.ip == i["res"] else "FAIL", f"LAN service on {lease.ip}")
    if ctx.node == "cli2":
        L.sh(f"ip addr add {EXT}/24 dev ens18")
        ok, out = L.systemd_run("rig-cli-ext", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cli2ext --bind {EXT} "
                                f"--http 8081 --tcp 9000 --udp 9001 --hold 9002")
        t.rec("svc.ext", "PASS" if ok else "FAIL", f"'internet' service for the egress tests on {EXT}:8081")
    t.run("client.nat", lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3, "LAN client reaches cliw through its firewall"))


# ============================================================ enrolment (K7)
def enrol(ctx, name, dut, extra=None):
    """Client side of the enrolment of `name` (dmz-client init/request/import/up). Returns the tunnel IP."""
    t, sy = ctx.t, ctx.sy
    os.makedirs(DIR, exist_ok=True)
    L.sh(f"rm -rf {DIR}; mkdir -p {DIR}")
    rc, out = client_cmd("init")
    t.rec("K7.init", "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:100] if out else out)
    req = f"{DIR}/{name}.req"
    rc, out = client_cmd("request", "--name", name, "--tunnel", TUN, "--out", req)
    fp = re.search(r"fingerprint: (\S+)", out)
    t.rec("K7.request", "PASS" if rc == 0 and fp else "FAIL", out[-160:].replace("\n", " | "))
    sy.put(f"req-{name}", {"blob": open(req).read(), "fp": fp.group(1) if fp else None})
    resp = sy.get(f"resp-{name}", timeout=480)
    if not resp:
        t.rec("K7.response", "FAIL", "no response from the firewall admin side")
        return None
    path = f"{DIR}/{name}.resp"
    with open(path, "w") as fh:
        fh.write(resp["blob"])
    rc, out = client_cmd("import", path, "--fingerprint", resp["server_fp"])
    t.rec("K7.import", "PASS" if rc == 0 and "wrote" in out else "FAIL", out[-200:].replace("\n", " | "))
    conf = f"{DIR}/{TUN}.conf"
    # adapt the config to the rig: no resolver changes, and only the routes this test needs
    txt = open(conf).read()
    txt = re.sub(r"^DNS\s*=.*\n", "", txt, flags=re.M)
    if extra:
        txt = extra(txt)
    open(conf, "w").write(txt)
    return txt


def d_enrol(ctx, name):
    """Firewall admin side: import the request, approve it, hand the response back."""
    t, d, sy = ctx.t, ctx.dut, ctx.sy
    got = sy.get(f"req-{name}", timeout=240)
    if not got:
        t.rec("K7.admin", "FAIL", f"no request from {name}")
        return
    rf = f"{L.STATE}/{name}.req"
    open(rf, "w").write(got["blob"])
    d.dmzctl(["vpn", "request", "deny", name])      # a request left by an aborted earlier run would be approved instead of this one (run 86)
    rc, out = d.dmzctl(["vpn", "request", "import", rf])
    t.rec("K7.import-req", "PASS" if rc == 0 and got["fp"] in out else "FAIL", out[-160:].replace("\n", " | "))
    args = ["vpn", "request", "approve", name, "--tunnel", TUN, "--ip", "auto", "--out", f"{L.STATE}/{name}.resp", "--yes"]
    if name == "cliw":
        args.append("--internet")
    if name == "cli2":
        args.append("--psk")
    rc, out = d.dmzctl(args)
    fp = re.search(r"server fingerprint \(tell the client\): (\S+)", out)
    t.rec("K7.approve", "PASS" if rc == 0 and fp else "FAIL", out[-240:].replace("\n", " | "))
    if rc == 0 and fp:
        sy.put(f"resp-{name}", {"blob": open(f"{L.STATE}/{name}.resp").read(), "server_fp": fp.group(1)})
    # the response must not carry the client's private key, the server must not hold it (K7: no private key on the server)
    leaked = L.sh(f"grep -rl 'PrivateKey' /etc/dmz 2>/dev/null | grep -v '/wg/' | head -3")[1]
    t.rec("K7.no-client-key", "PASS" if not leaked else "FAIL", "no client private key under /etc/dmz")


def restrict(routes):
    def f(txt):
        return re.sub(r"^AllowedIPs\s*=.*$", "AllowedIPs = " + ", ".join(routes), txt, flags=re.M)
    return f


def bring_up(ctx, tag="K2", ping="10.99.0.1"):
    t = ctx.t
    t0 = time.time()
    rc, out = L.sh(L.client_argv() + ["--dir", DIR, "up", TUN], timeout=60)
    t.rec(f"{tag}.up", "PASS" if rc == 0 else "FAIL", out[-200:].replace("\n", " | "))
    # first traffic triggers the handshake
    L.ping_stats(ping, 2, interval=0.3)
    ok = wg_handshake(within=5)
    t.rec(f"{tag}.handshake", "PASS" if ok else "FAIL", f"handshake {'within' if ok else 'NOT within'} 5 s of bringing the tunnel up ({time.time() - t0:.1f}s)")
    return ok


def tunnel_ip():
    m = re.search(r"^Address\s*=\s*([\d.]+)", open(f"{DIR}/{TUN}.conf").read(), re.M)
    return m.group(1) if m else None


def blk_enrol(ctx):
    n = ctx.node
    if n in ("hosta", "hostc"):
        for peer, dn in PEERS.items():
            if dn == n:
                d_enrol(ctx, peer)
        ctx.data["peers"] = [p for p, dn in PEERS.items() if dn == n]
        return
    dn = PEERS[n]
    if n == "cliw":
        txt = enrol(ctx, "cliw", dn, extra=lambda s: restrict(["10.99.0.0/24", f"{EXT}/32"])(s))
    elif n == "cli2":
        txt = enrol(ctx, "cli2", dn, extra=lambda s: s)       # LAN routes come from the response
    else:
        txt = enrol(ctx, "cli1", dn, extra=lambda s: s)
    if txt is None:
        return
    if n == "cli1":
        # for the "peer without internet is blocked" test: ask for the external host too
        txt2 = re.sub(r"^(AllowedIPs\s*=.*)$", lambda m: m.group(1) + f", {EXT}/32", txt, flags=re.M)
        open(f"{DIR}/{TUN}.conf", "w").write(txt2)
    bring_up(ctx)
    ctx.data["tip"] = tunnel_ip()
    ctx.sy.put(f"tip-{n}", ctx.data["tip"])


FLOWS = [("tcp", 80), ("tcp", 22), ("tcp", 9000), ("tcp", 9002), ("udp", 5353), ("icmp", None)]


def probe_flow(proto, port, target):
    if proto == "tcp":
        return L.tcp_probe(target, port, timeout=3)
    if proto == "udp":
        return "open" if L.udp_echo(target, port, timeout=2, tries=1) else "dropped"
    return "open" if L.ping_stats(target, 2, wait=1)[1] else "dropped"


def blk_policy_probe(ctx):
    """K3: the policy matrix through the tunnel; K4: `explain` agrees with every flow."""
    n = ctx.node
    if n == "cliw" or n.startswith("host"):
        if n.startswith("host"):
            for peer in ctx.data.get("peers", []):
                if peer == "cliw":
                    continue
                got = ctx.sy.get(f"probe-{peer}", timeout=240)
                if not got:
                    ctx.t.rec("K4", "FAIL", f"no probe results from {peer}")
                    continue
                agree, lines = 0, []
                for (proto, port), status in zip(FLOWS, got["status"]):
                    args = ["vpn", "explain", peer, "--to", INFO[ctx.node]["res"], "--proto", proto]
                    if port:
                        args += ["--port", str(port)]
                    rc, out = ctx.dut.dmzctl(args)
                    allow = rc == 0 and "ALLOW" in out
                    reached = status in ("open", "refused")
                    ok = allow == reached
                    agree += ok
                    lines.append(f"{proto}/{port}: explain={'ALLOW' if allow else 'DENY'} probe={status}{'' if ok else '  <-- MISMATCH'}")
                ctx.t.rec(f"K4.{peer}", "PASS" if agree == len(FLOWS) else "FAIL", f"{agree}/{len(FLOWS)} flows agree: " + "; ".join(lines))
        return
    target = info(ctx)["res"]
    status = [probe_flow(p, port, target) for p, port in FLOWS]
    ctx.sy.put(f"probe-{n}", {"status": status})
    exp = {"tcp/80": "open", "tcp/9000": "dropped", "tcp/9002": "dropped", "udp/5353": "dropped"}
    got = {f"{p}/{port}": s for (p, port), s in zip(FLOWS, status)}
    bad = {k: (v, got[k]) for k, v in exp.items() if got.get(k) != v and not (v == "dropped" and got.get(k) in ("unreachable",))}
    ctx.t.rec("K3", "PASS" if not bad else "FAIL", f"through the tunnel to the LAN host {target}: {got}; unexpected {bad}")
    ctx.t.rec("K3.icmp", "PASS" if got.get("icmp/None") == "open" else "FAIL", "ping the LAN host through the tunnel is permitted")
    j = L.http_json(target, 80)
    ctx.t.rec("K2.web", "PASS" if jfield(j, "service") == info(ctx)["client"] else "FAIL", f"web service on the LAN client through the tunnel: {j}")


def d_egress_set(ctx):
    """The internet permission does not cover private (RFC1918) destinations unless asked: the rig's "internet"
    host sits on 10.77.5.0/24, so allow private for this peer (the default stays tested by K6.denied)."""
    if ctx.node == "hosta":
        ctx.dut.edit(["vpn", "policy", "set", "cliw", "--peer", "--internet-allow-private", "true"], "K6.private")


def blk_egress(ctx):
    """K6: cliw has the internet permission (masqueraded as the WAN address); cli1 does not."""
    n, t = ctx.node, ctx.t
    if n == "cliw":
        j = L.http_json(EXT, 8081, timeout=5)
        t.rec("K6.egress", "PASS" if jfield(j, "client") == L.ip_of("hosta") else "FAIL",
              f"the 'internet' host cli2 sees the tunnel peer as {jfield(j, 'client')} (want hosta's WAN {L.ip_of('hosta')})")
    elif n == "cli1":
        st = L.tcp_probe(EXT, 8081, timeout=3)
        t.rec("K6.denied", "PASS" if st == "dropped" else "FAIL", f"a peer without the internet rule reaching {EXT}: {st} (want dropped)")
    elif n == "hosta":
        rc, out = ctx.dut.dmzctl(["vpn", "access", "--internet"])
        t.rec("K6.access", "PASS" if rc == 0 and "cliw" in out and "cli1" not in out else "FAIL", out[-200:].replace("\n", " | "))


def d_egress_ip(ctx):
    if ctx.node == "hosta":
        ctx.dut.edit(["addr", "add", "wan", f"{L.SPARES[0]}/24"], "K6.addr")
        ctx.dut.edit(["vpn", "policy", "set", "cliw", "--peer", "--egress-ip", L.SPARES[0]], "K6.egress-ip")


def c_egress_ip(ctx):
    if ctx.node == "cliw":
        # poll up to ~20 s: right after the policy apply one 5 s request can go unanswered (run 115: None, then the tunnel settled)
        tries, j = 0, None
        while tries < 4:
            tries += 1
            j = L.http_json(EXT, 8081, timeout=5)
            if jfield(j, "client") == L.SPARES[0]:
                break
            time.sleep(2)
        ctx.t.rec("K6.egress_ip", "PASS" if jfield(j, "client") == L.SPARES[0] else "FAIL",
                  f"with egress_ip the tunnel peer is seen as {jfield(j, 'client')} (want {L.SPARES[0]}; {tries} request(s))")


def d_isolation_set(ctx, isolation):
    if ctx.node == "hosta":
        def f(c):
            tn = c["vpn"]["remote"]["tunnels"][0]
            tn["client_isolation"] = isolation
            tn["policy"]["default"] = "allow"
        ctx.dut.mutate(f"K5.{isolation}", f, tags="vpn")


def blk_iso_set_true(ctx):
    d_isolation_set(ctx, True)


def blk_iso_set_false(ctx):
    d_isolation_set(ctx, False)


def blk_iso_services(ctx):
    if ctx.node == "cliw":
        tip = ctx.sy.get("tip-cliw", 60)
        if tip:
            ok, out = L.systemd_run("rig-cliw-tun", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cliw-tun --bind {tip} "
                                    f"--http 8082 --tcp 9010 --udp 9011 --hold 9012")
            ctx.t.rec("K5.svc", "PASS" if ok else "FAIL", f"service on the tunnel address {tip}")


def blk_iso_probe(ctx, expect_open):
    if ctx.node == "cli1":
        tip = ctx.sy.get("tip-cliw", 60)
        j = L.http_json(tip, 8082, timeout=3)
        want = "reachable" if expect_open else "blocked"
        good = (j is not None) == expect_open
        ctx.t.rec(f"K5.{'open' if expect_open else 'isolated'}", "PASS" if good else "FAIL",
                  f"client_isolation {'false' if expect_open else 'true'}: cli1 -> cliw's tunnel address {tip}: "
                  f"{'answered' if j else 'no answer'} (want {want})")


def blk_iso_probe_true(ctx):
    blk_iso_probe(ctx, False)


def blk_iso_probe_false(ctx):
    blk_iso_probe(ctx, True)


def d_restore(ctx):
    if ctx.node.startswith("host"):
        cfg = ctx.dut.load()
        base = ctx.data["base"]
        # keep the enrolled peers, restore the tunnel settings
        cfg["vpn"]["remote"]["tunnels"][0]["client_isolation"] = True
        cfg["vpn"]["remote"]["tunnels"][0]["policy"]["default"] = "deny"
        ctx.dut.apply(cfg, "restore-vpn", tags="vpn")


def blk_psk(ctx):
    """K11: cli2 was enrolled with a preshared key: it works; a wrong key does not."""
    n, t = ctx.node, ctx.t
    if n != "cli2":
        return
    conf = f"{DIR}/{TUN}.conf"
    txt = open(conf).read()
    t.rec("K11.psk", "PASS" if "PresharedKey" in txt else "FAIL", "the enrolled config carries a PresharedKey")
    t.rec("K11.works", "PASS" if wg_handshake(within=2) else "FAIL", "tunnel with the right PSK is up")
    bad = re.sub(r"^PresharedKey\s*=.*$", "PresharedKey = " + L.sh("wg genpsk")[1], txt, flags=re.M)
    L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])
    open(conf, "w").write(bad)
    L.sh(L.client_argv() + ["--dir", DIR, "up", TUN])
    L.ping_stats("10.99.0.1", 2, interval=0.3)
    time.sleep(6)
    rc, out = L.sh(f"wg show {TUN} latest-handshakes")
    hs = [int(x.split()[-1]) for x in out.splitlines() if x.strip()]
    t.rec("K11.wrong", "PASS" if not any(hs) or max(hs) == 0 else "FAIL", f"wrong PSK: handshake {'none' if not any(hs) else hs}")
    L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])
    open(conf, "w").write(txt)
    L.sh(L.client_argv() + ["--dir", DIR, "up", TUN])
    L.ping_stats("10.99.0.1", 2, interval=0.3)
    t.rec("K11.back", "PASS" if wg_handshake(within=6) else "FAIL", "restored PSK: tunnel is up again")


def blk_rotate(ctx):
    """K8: rotate cli1's key on the server, reconnect with the new one."""
    n, t = ctx.node, ctx.t
    if n == "cli1":
        priv = L.sh("wg genkey")[1]
        pub = L.sh("wg pubkey", input=priv + "\n")[1]
        ctx.sy.put("rot-cli1", {"pub": pub})
        ok = ctx.sy.get("rot-cli1-done", timeout=300)
        conf = f"{DIR}/{TUN}.conf"
        L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])
        txt = open(conf).read()
        old = re.search(r"^PrivateKey\s*=\s*(\S+)", txt, re.M).group(1)
        open(conf, "w").write(txt.replace(old, priv))
        L.sh(L.client_argv() + ["--dir", DIR, "up", TUN])
        L.ping_stats("10.99.0.1", 2, interval=0.3)
        t.rec("K8.client", "PASS" if ok and wg_handshake(within=6) and L.tcp_probe(info(ctx)["res"], 80) == "open" else "FAIL",
              "reconnected with the rotated key and reached the LAN host")
    elif n == "hosta":
        got = ctx.sy.get("rot-cli1", timeout=120)
        rc, out = ctx.dut.dmzctl(["vpn", "client", "rotate", "cli1", "--pubkey", got["pub"]])
        t.rec("K8.rotate", "PASS" if rc == 0 else "FAIL", out[-200:].replace("\n", " | "))
        ctx.sy.put("rot-cli1-done", rc == 0)
    elif n == "hostc":
        rc, out = ctx.dut.dmzctl(["vpn", "client", "list"])
        t.rec("K8.list", "PASS" if rc == 0 and "cli2" in out else "FAIL", out[-160:].replace("\n", " | "))
        # server key rotation: every client has to be told the new server public key
        old = L.sh("cat /etc/dmz/wg/wgr0/public.key")[1].strip()
        rc, out = ctx.dut.dmzctl(["vpn", "key", "rotate", TUN])
        m = re.search(r"new server key for \S+: (\S+)", out)
        pub = m.group(1) if m else None
        t.rec("K8.srv-rotate", "PASS" if rc == 0 and pub and pub != old else "FAIL", out[-240:].replace("\n", " | "))
        shown = L.sh("cat /etc/dmz/wg/wgr0/public.key")[1].strip()
        live = L.sh("ip netns exec remote wg show wgr0 public-key")[1].strip()
        t.rec("K8.srv-key-file", "PASS" if pub and shown == pub else "FAIL", f"public.key holds the new key ({shown})")
        t.rec("K8.srv-live", "PASS" if pub and live == pub else "FAIL", f"the running tunnel uses the new key ({live})")
        ctx.sy.put("srvkey-cli2", {"pub": pub})
    elif n == "cli2":
        got = ctx.sy.get("srvkey-cli2", timeout=300)
        conf = f"{DIR}/{TUN}.conf"
        txt = open(conf).read()
        L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])
        L.sh(L.client_argv() + ["--dir", DIR, "up", TUN])
        L.ping_stats("10.99.0.1", 2, interval=0.3)
        stale = not wg_handshake(within=6)
        t.rec("K8.srv-stale", "PASS" if stale else "FAIL", "a client still holding the old server key cannot handshake")
        if got and got.get("pub"):
            L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])
            open(conf, "w").write(re.sub(r"^PublicKey\s*=.*$", "PublicKey = " + got["pub"], txt, flags=re.M))
            L.sh(L.client_argv() + ["--dir", DIR, "up", TUN])
            L.ping_stats("10.99.0.1", 2, interval=0.3)
            t.rec("K8.srv-client", "PASS" if wg_handshake(within=6) and L.tcp_probe(info(ctx)["res"], 80) == "open" else "FAIL",
                  "with the new server key in its config the client reconnects and reaches the LAN host")
        else:
            t.rec("K8.srv-client", "FAIL", "no new server key from hostc")


# ============================================================ site to site (K9)
S2S_ADDR = {"hosta": ("172.31.1.1/30", "172.31.1.2"), "hostc": ("172.31.1.2/30", "172.31.1.1")}
REMOTE = {"hosta": "192.168.88.0/24", "hostc": "192.168.17.0/24"}
OTHER = {"hosta": "hostc", "hostc": "hosta"}


def d_s2s_add(ctx):
    n, d, t = ctx.node, ctx.dut, ctx.t
    dummy = L.sh("wg genkey | wg pubkey")[1]
    addr, rip = S2S_ADDR[n]
    other = OTHER[n]
    ok = d.edit(["vpn", "site", "add", other, "--endpoint", f"{L.ip_of(other)}:51821", "--pubkey", dummy, "--remote", REMOTE[n],
                 "--address", addr, "--ip", rip, "--port", "51821"], "K9.add")
    if ok:
        d.edit(["vpn", "policy", "set", other, "--default", "deny", "--add-rule", "permit lan tcp/80",
                "--inbound-default", "deny", "--add-inbound-rule", "permit lan tcp/80"], "K9.policy")
    rc, out = d.dmzctl(["vpn", "key", "show-public", other])
    key = out.splitlines()[0].strip() if rc == 0 and out else None
    t.rec("K9.key", "PASS" if key and len(key) == 44 else "FAIL", f"this end's tunnel public key: {key}")
    ctx.sy.put(f"s2s-key-{n}", key)


def d_s2s_key(ctx):
    n, d, t = ctx.node, ctx.dut, ctx.t
    other = OTHER[n]
    key = ctx.sy.get(f"s2s-key-{other}", timeout=240)
    if not key:
        t.rec("K9.peerkey", "FAIL", "no public key from the other site")
        return

    def f(c):
        for g in c["vpn"].values():
            for tn in g.get("tunnels", []):
                if tn["name"] == other:
                    for p in tn["peers"]:
                        p["public_key"] = key
    d.mutate("K9.key", f, tags="vpn")


def c_s2s_probe(ctx):
    t, i = ctx.t, info(ctx)
    other = OTHER[dut_of(ctx)]
    target = INFO[other]["res"]
    time.sleep(5)
    L.ping_stats(target, 3, ns=NS, src=i["res"])
    j = L.http_json(target, 80, ns=NS, src=i["res"], timeout=5)
    t.rec("K9.route", "PASS" if jfield(j, "service") == INFO[other]["client"] else "FAIL",
          f"{ctx.node} ({i['res']}) -> {target}:80 across the site tunnel: {j}")
    t.rec("K9.policy", "PASS" if L.tcp_probe(target, 9000, timeout=3, ns=NS, src=i["res"]) == "dropped" else "FAIL",
          "other ports across the tunnel are denied by the policy")
    t.rec("K9.icmp", "PASS" if L.ping_stats(target, 2, ns=NS, src=i["res"])[1] == 0 else "FAIL",
          "ICMP across the tunnel is not permitted by the policy")


def d_s2s_check(ctx):
    rc, out = ctx.dut.dmzctl(["vpn", "status"])
    ctx.t.rec("K9.status", "PASS" if rc == 0 and OTHER[ctx.node] in out else "FAIL", out[-200:].replace("\n", " | "))

# ============================================================ DNS across the site tunnel (docs/DNS-DESIGN.md section 7)
FAR = "far.test"


def d_nvia_set(ctx):
    """N12: a zone forwarded to the DNS server behind the site tunnel (a stub on the far LAN client). The far end must let the
    queries in: its tunnel policy gets `permit lan udp/53` (the box's own queries leave with its LAN address as the source)."""
    t, d, n = ctx.t, ctx.dut, ctx.node
    other = OTHER[n]
    d.edit(["vpn", "policy", "set", other, "--add-rule", "permit lan udp/53"], "N12.policy")

    def f(c):
        c.setdefault("dns", {}).setdefault("overrides", {}).setdefault("zones", []).append(
            {"zone": FAR, "forward": [INFO[other]["res"]], "via": other})

    if d.mutate("N12.zone", f, tags="dns,dhcp") is None:
        return
    ctx.data["dd_pid"] = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    rc, out = L.sh("dnsdist -C /etc/dmz/dns-client.lua -c -e 'showServers()'")
    t.rec("N12.server", "PASS" if rc == 0 and INFO[other]["res"] in out else "FAIL", f"the pool for {FAR} exists: {out[-240:]}")


def c_nvia_stub(ctx):
    t, i = ctx.t, info(ctx)
    ok, out = L.systemd_run("rig-dnsstub", f"python3 {L.STATE}/bin/dnsstub.py --bind {i['res']} --port 53", ns=NS)
    t.rec("N12.stub", "PASS" if ok else "FAIL", f"a DNS stub on {i['res']}:53 (the far zone's server) {out[-100:]}")
    time.sleep(8)                                   # the stub is up on both sides, and the health checks have seen it


def c_nvia_q(ctx):
    t, i = ctx.t, info(ctx)
    st, fl, ans, rc, raw = L.dig(i["lan"], f"x.{FAR}", ns=NS)
    got = sorted(a[-1] for a in ans)
    t.rec("N12.forward", "PASS" if (st, got) == ("NOERROR", ["192.0.2.53"]) else "FAIL",
          f"x.{FAR} from {ctx.node}'s LAN, answered by the stub across the site tunnel -> {st} {got}")
    first = None
    for _ in range(2):          # one retry after 3 s: an internet lookup can time out once (run 114: TIMEOUT on cli2, NOERROR on cli1)
        st, fl, ans, rc, raw = L.dig(i["lan"], "example.com", ns=NS)
        if st == "NOERROR":
            break
        first = first or st
        time.sleep(3)
    t.rec("N12.public", "PASS" if st == "NOERROR" else "FAIL",
          f"a public name still resolves: {st}" + (f" (first try {first}, retried once)" if first else ""))


def d_nvia_down(ctx):
    L.sh(f"systemctl stop dmz-vpn@s2s.service")
    time.sleep(9)                                   # two failed health checks


def c_nvia_q2(ctx):
    t, i = ctx.t, info(ctx)
    t0 = time.time()
    st, fl, ans, rc, raw = L.dig(i["lan"], f"y.{FAR}", opts="+time=3 +tries=1", ns=NS)
    dt = time.time() - t0
    t.rec("N12.down", "PASS" if st == "SERVFAIL" and dt < 2.5 else "FAIL", f"with the tunnel down y.{FAR} -> {st} in {dt:.1f}s (want SERVFAIL, quickly)")
    st, fl, ans, rc, raw = L.dig(i["lan"], "example.com", ns=NS)
    t.rec("N12.down-public", "PASS" if st == "NOERROR" else "FAIL", f"other names are not affected: {st}")


def site_handshake(within=40):
    """True once any tunnel in any namespace of this node has a handshake (the site tunnel lives in its own namespace)."""
    end = time.time() + within
    while time.time() < end:
        for ns in [None] + [ln.split()[0] for ln in L.sh("ip netns list")[1].splitlines() if ln.strip()]:
            rc, out = L.sh("wg show all latest-handshakes", ns=ns)
            if rc == 0 and any(int(x.split()[-1] or 0) > 0 for x in out.splitlines() if x.strip()):
                return True
        time.sleep(1)
    return False


def d_nvia_up(ctx):
    L.sh("systemctl start dmz-vpn@s2s.service")
    ok = site_handshake()
    ctx.t.rec("N12.up", "PASS" if ok else "FAIL", f"the site tunnel {OTHER[ctx.node]} has a handshake again")


def c_nvia_q3(ctx):
    t, i = ctx.t, info(ctx)
    got, st = [], None
    for _ in range(20):
        st, fl, ans, rc, raw = L.dig(i["lan"], f"z.{FAR}", opts="+time=2 +tries=1", ns=NS)
        got = sorted(a[-1] for a in ans)
        if got:
            break
        time.sleep(1.5)
    t.rec("N12.back", "PASS" if got == ["192.0.2.53"] else "FAIL", f"after the tunnel is back z.{FAR} -> {st} {got} (no restart of dnsdist)")


def d_nvia_restore(ctx):
    t, d, n = ctx.t, ctx.dut, ctx.node
    pid = L.sh("systemctl show dnsdist -p MainPID --value")[1].strip()
    t.rec("N12.same-pid", "PASS" if pid == ctx.data.get("dd_pid") else "FAIL", f"dnsdist was not restarted through the outage ({ctx.data.get('dd_pid')} -> {pid})")
    L.stop_unit("rig-dnsstub")

    def f(c):
        z = c.get("dns", {}).get("overrides", {}).get("zones", [])
        c["dns"]["overrides"]["zones"] = [x for x in z if x["zone"] != FAR]
        if not c["dns"]["overrides"]["zones"]:
            del c["dns"]
    d.mutate("N12.restore", f, tags="dns,dhcp")
    d.edit(["vpn", "policy", "set", OTHER[n], "--del-rule", "2"], "N12.unpolicy")



# ============================================================ second isolated tunnel (K13)
ISO_TUN, ISO_DIR, ISO_PORT, ISO_ADDR = "wgi0", f"{L.STATE}/dmzclient-iso", 51823, "10.99.1.1"
ISO_PEER = "cliw-iso"


def d_k13_set(ctx):
    """hosta gets a second tunnel in its own namespace (`isolate: true`); both tunnels have `default: allow`."""
    if ctx.node != "hosta":
        return

    def f(c):
        c["vpn"]["iso"] = {"tunnels": [{
            "name": ISO_TUN, "listen_port": ISO_PORT, "address": f"{ISO_ADDR}/24", "endpoint": f"{L.ip_of('hosta')}:{ISO_PORT}",
            "isolate": True, "transit": "10.99.255.12/30", "policy": {"default": "allow"}, "peers": []}]}
        c["vpn"]["remote"]["tunnels"][0]["policy"]["default"] = "allow"
    ctx.dut.mutate("K13.add", f)
    rc, out = L.sh("ip netns list")
    ctx.t.rec("K13.ns", "PASS" if "iso-wgi0" in out else "FAIL", f"the isolated tunnel has its own namespace: {out.split()}")
    rc, out = ctx.dut.dmzctl(["vpn", "status"])
    ctx.t.rec("K13.status", "PASS" if rc == 0 and ISO_TUN in out else "FAIL", out[-200:].replace("\n", " | "))


def blk_k13_enrol(ctx):
    n, t = ctx.node, ctx.t
    if n == "hosta":
        with using(ISO_DIR, ISO_TUN):
            d_enrol(ctx, ISO_PEER)
    elif n == "cliw":
        L.sh(L.client_argv() + ["--dir", DIR, "down", TUN])             # wgr0 off: its 10.99.0.0/24 route would shadow
        L.stop_unit("rig-cliw-tun")
        with using(ISO_DIR, ISO_TUN):
            lan = INFO["hosta"]["net"] + ".0/24"
            txt = enrol(ctx, ISO_PEER, "hosta", extra=lambda s: restrict([f"10.99.1.0/24", "10.99.0.0/24", lan])(s))
            if txt is None:
                return
            if bring_up(ctx, "K13", ping=ISO_ADDR):
                tip = tunnel_ip()
                ctx.data["iso-tip"] = tip
                ctx.sy.put("tip-iso", tip)
                ok, out = L.systemd_run("rig-cliw-iso", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cliw-iso --bind {tip} "
                                        f"--http 8084 --tcp 9020 --udp 9021 --hold 9022")
                t.rec("K13.svc", "PASS" if ok else "FAIL", f"service on the isolated tunnel address {tip}")
    elif n == "cli1":
        tip = ctx.sy.get("tip-cli1", 60) or ctx.data.get("tip")
        ok, out = L.systemd_run("rig-cli1-tun", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cli1-tun --bind {tip} "
                                f"--http 8083 --tcp 9030 --udp 9031 --hold 9032")
        t.rec("K13.svc1", "PASS" if ok else "FAIL", f"service on cli1's tunnel address {tip}")
        # let cli1 try to route into the isolated tunnel's range
        conf = f"{DIR}/{TUN}.conf"
        txt = re.sub(r"^(AllowedIPs\s*=.*)$", lambda m: m.group(1) + ", 10.99.1.0/24", open(conf).read(), flags=re.M)
        client_cmd("down", TUN)
        open(conf, "w").write(txt)
        client_cmd("up", TUN)
        L.ping_stats("10.99.0.1", 2, interval=0.3)
        t.rec("K13.cli1-up", "PASS" if wg_handshake(within=6) else "FAIL", "cli1's tunnel is up with the isolated range in its AllowedIPs")


def blk_k13_probe(ctx):
    n, t = ctx.node, ctx.t
    if n == "cli1":
        iso = ctx.sy.get("tip-iso", 60)
        t.rec("K13.control-wgr0", "PASS" if L.ping_stats("10.99.0.1", 2)[1] >= 1 else "FAIL", "cli1's own tunnel works")
        j = L.http_json(iso, 8084, timeout=3)
        t.rec("K13.to-iso", "PASS" if j is None else "FAIL",
              f"cli1 (default allow) -> {iso}:8084 on the isolated tunnel: {'answered' if j else 'no answer'} (want none)")
    elif n == "cliw":
        tip = ctx.data.get("iso-tip")
        other = ctx.sy.get("tip-cli1", 60)
        res = INFO["hosta"]["res"]
        j = L.http_json(res, 80, timeout=4, src=tip)
        t.rec("K13.iso-lan", "PASS" if jfield(j, "service") == INFO["hosta"]["client"] else "FAIL",
              f"the isolated tunnel (default allow) reaches the LAN host {res}:80: {j}")
        j = L.http_json(other, 8083, timeout=3, src=tip)
        t.rec("K13.from-iso", "PASS" if j is None else "FAIL",
              f"cliw via the isolated tunnel -> cli1's tunnel address {other}:8083: {'answered' if j else 'no answer'} (want none)")


# ============================================================ BGP over a tunnel (K10)
FIX_DIR = f"{L.STATE}/bird-fix"


def fixture_prefixes(rc_out):
    return re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", rc_out)


def blk_k10_set(ctx):
    n, t = ctx.node, ctx.t
    if n == "cliw":
        rc, out = L.sh("pacman -S --needed --noconfirm bird", timeout=400)
        t.rec("K10.pkg", "PASS" if L.sh("command -v bird && command -v birdc")[0] == 0 else "FAIL", f"bird on the fixture host: {out[-100:]}")
        os.makedirs(FIX_DIR, exist_ok=True)
        priv = L.sh("wg genkey")[1]
        pub = L.sh("wg pubkey", input=priv + "\n")[1]
        ctx.sy.put("bgp-fix-pub", pub)
        got = ctx.sy.get("bgp-dut", timeout=900)
        if not got:
            t.rec("K10.fixture", "FAIL", "no tunnel key from hosta")
            return
        with open(f"{FIX_DIR}/key", "w") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(priv + "\n")
        L.sh(f"ip link del {birdfix.TUNNEL} 2>/dev/null")
        cmds = [f"ip link add {birdfix.TUNNEL} type wireguard",
                f"wg set {birdfix.TUNNEL} private-key {FIX_DIR}/key listen-port 0 peer {got['pub']} "
                f"endpoint {L.ip_of('hosta')}:{birdfix.PORT} persistent-keepalive 5 "
                f"allowed-ips {birdfix.DUT_ADDR}/32,{birdfix.HOST_END}/32,{INFO['hosta']['net']}.0/24",
                f"ip addr add {birdfix.FIX_ADDR}/30 dev {birdfix.TUNNEL}",
                f"ip link set {birdfix.TUNNEL} up mtu 1380",
                f"ip route add {birdfix.HOST_END}/32 dev {birdfix.TUNNEL}"]
        bad = [c for c in cmds if L.sh(c)[0] != 0]
        t.rec("K10.tunnel", "PASS" if not bad else "FAIL", f"fixture end of the tunnel, failing: {bad}")
        with open(f"{FIX_DIR}/bird.conf", "w") as fh:
            fh.write(birdfix.fixture_conf(log=f'"{FIX_DIR}/bird.log" all'))
        chk = L.sh(f"bird -p -c {FIX_DIR}/bird.conf")
        t.rec("K10.fixture-conf", "PASS" if chk[0] == 0 else "FAIL", chk[1][-200:])
        ok, out = L.systemd_run("rig-bird-fix", f"bird -f -c {FIX_DIR}/bird.conf -s {FIX_DIR}/bird.ctl")
        t.rec("K10.fixture", "PASS" if ok else "FAIL", f"fixture bird (AS {birdfix.FIX_ASN}) running: {out[-100:]}")
    elif n == "hosta":
        d = ctx.dut
        fix = ctx.sy.get("bgp-fix-pub", timeout=600)
        if not fix:
            t.rec("K10.config", "FAIL", "no fixture key from cliw")
            return
        with open(birdfix.BIRD_CONF, "w") as fh:
            fh.write(birdfix.operator_conf(L.ip_of("hosta")))
        cfg = birdfix.with_bgp(d.load(), L.ip_of("hosta"), fix, [birdfix.PREFIXES[0]])
        ctx.data["k10cfg"] = cfg
        rc, out = d.apply(cfg, "K10.apply")
        t.rec("K10.service", "PASS" if rc == 0 and L.sh("systemctl is-active bird")[1] == "active" else "FAIL",
              f"bird.service active after the apply: {L.sh('systemctl is-active bird')[1]}")
        rc, out = d.dmzctl(["vpn", "key", "show-public", birdfix.TUNNEL])
        key = out.splitlines()[0].strip() if rc == 0 and out else None
        t.rec("K10.key", "PASS" if key and len(key) == 44 else "FAIL", f"tunnel public key {key}")
        ctx.sy.put("bgp-dut", {"pub": key})
        rc, out, dt = d.ansible()
        m = re.search(r"changed=(\d+)", out)
        t.rec("K10.idempotent", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def poll(fn, within=90, every=3):
    end = time.time() + within
    last = None
    while time.time() < end:
        last = fn()
        if last[0]:
            return last
        time.sleep(every)
    return last


def blk_k10_check(ctx):
    n, t = ctx.node, ctx.t
    if n == "hosta":
        ok, out = poll(lambda: ("Established" in (o := L.sh("birdc show protocols dmz_fixture")[1]), o))
        t.rec("K10.session", "PASS" if ok else "FAIL", out.replace("\n", " | ")[-200:])
        ok, out = poll(lambda: (birdfix.PREFIXES[0] in (o := L.sh("birdc show route protocol dmz_fixture")[1]), o), within=30)
        t.rec("K10.import", "PASS" if ok and birdfix.PREFIXES[1] not in out else "FAIL",
              f"learned {fixture_prefixes(out)} from the fixture, which announces {list(birdfix.PREFIXES)}; remote_prefixes admit only {birdfix.PREFIXES[0]}")
        k0 = L.sh(f"ip route show {birdfix.PREFIXES[0]}")[1]
        k1 = L.sh(f"ip route show {birdfix.PREFIXES[1]}")[1]
        if not ok or "bird" not in k0:   # run 1421 (BIRD 3.4.1): session up, nothing learned; keep BIRD's own view
            L.diag_private(t, "C.K10.import.hosta", ["bird --version", "birdc show protocols all dmz_fixture", "birdc show route all",
                                                     "birdc show route filtered", "grep -rn -B2 -A12 'filter\\|import' /etc/bird/dmz-vpn.conf | head -n 80",
                                                     "journalctl -u bird --no-pager -n 40"])
        t.rec("K10.kernel", "PASS" if "bird" in k0 and not k1 else "FAIL",
              f"kernel route for the admitted prefix: {k0!r}; for the filtered one: {k1!r}")
        rc, out = ctx.dut.dmzctl(["vpn", "status"])
        t.rec("K10.status", "PASS" if rc == 0 and "fixture" in out else "FAIL", out[-160:].replace("\n", " | "))
    elif n == "cliw":
        sock = f"{FIX_DIR}/bird.ctl"
        ok, out = poll(lambda: ("Established" in (o := L.sh(f"birdc -s {sock} show protocols hosta")[1]), o))
        t.rec("K10.fixture-session", "PASS" if ok else "FAIL", out.replace("\n", " | ")[-200:])
        lan = INFO["hosta"]["net"] + ".0/24"
        ok, out = poll(lambda: (lan in (o := L.sh(f"birdc -s {sock} show route protocol hosta")[1]), o), within=30)
        t.rec("K10.export", "PASS" if ok and len(fixture_prefixes(out)) == 1 else "FAIL",
              f"the fixture learned {fixture_prefixes(out)} from hosta (only the LAN, {lan}, is exported)")


def d_k10_flip(ctx):
    if ctx.node != "hosta":
        return
    cfg = ctx.data.get("k10cfg")
    if not cfg:
        return
    birdfix.set_prefixes(cfg, [birdfix.PREFIXES[1]])
    rc, out = ctx.dut.apply(cfg, "K10.flip")
    ctx.t.rec("K10.flip-apply", "PASS" if rc == 0 else "FAIL", f"remote_prefixes now {birdfix.PREFIXES[1]}")


def blk_k10_flip_check(ctx):
    if ctx.node != "hosta":
        return
    t = ctx.t
    ok, out = poll(lambda: (birdfix.PREFIXES[1] in (o := L.sh("birdc show route protocol dmz_fixture")[1]) and birdfix.PREFIXES[0] not in o, o), within=90)
    t.rec("K10.flip", "PASS" if ok else "FAIL", f"after changing remote_prefixes the import filter follows: {fixture_prefixes(out)}")
    k0 = L.sh(f"ip route show {birdfix.PREFIXES[0]}")[1]
    t.rec("K10.flip-kernel", "PASS" if not k0 else "FAIL", f"the previously admitted prefix is gone from the kernel: {k0!r}")


def blocks():
    B = []
    B.append(Block("apply", {"dut": d_apply, "wan": w_prep}, timeout=1800))
    B.append(Block("clients", {"client": c_clients}, timeout=300))
    B.append(Block("enrol", {"dut": blk_enrol, "client": blk_enrol, "wan": blk_enrol}, timeout=900))
    B.append(Block("k12", {"wan": w_k12}, timeout=400))
    B.append(Block("policy", {"dut": blk_policy_probe, "client": blk_policy_probe}, timeout=600))
    B.append(Block("egress-set", {"dut": d_egress_set}, timeout=900))
    B.append(Block("egress", {"dut": blk_egress, "client": blk_egress, "wan": blk_egress}, timeout=300))
    B.append(Block("egress-ip-set", {"dut": d_egress_ip}, timeout=900))
    B.append(Block("egress-ip", {"wan": c_egress_ip}, timeout=120))
    B.append(Block("iso-svc", {"wan": blk_iso_services}, timeout=120))
    B.append(Block("iso-true-set", {"dut": blk_iso_set_true}, timeout=900))
    B.append(Block("iso-true", {"client": blk_iso_probe_true}, timeout=120))
    B.append(Block("iso-false-set", {"dut": blk_iso_set_false}, timeout=900))
    B.append(Block("iso-false", {"client": blk_iso_probe_false}, timeout=120))
    B.append(Block("iso-restore", {"dut": d_restore}, timeout=900))
    B.append(Block("psk", {"client": blk_psk}, timeout=300))
    B.append(Block("rotate", {"dut": blk_rotate, "client": blk_rotate}, timeout=600))
    B.append(Block("s2s-add", {"dut": d_s2s_add}, timeout=1200))
    B.append(Block("s2s-key", {"dut": d_s2s_key}, timeout=900))
    B.append(Block("s2s-probe", {"client": c_s2s_probe, "dut": d_s2s_check}, timeout=300))
    B.append(Block("nvia-set", {"dut": d_nvia_set}, timeout=1200))
    B.append(Block("nvia-stub", {"client": c_nvia_stub}, timeout=120))
    B.append(Block("nvia-q", {"client": c_nvia_q}, timeout=120))
    B.append(Block("nvia-down", {"dut": d_nvia_down}, timeout=120))
    B.append(Block("nvia-q2", {"client": c_nvia_q2}, timeout=120))
    B.append(Block("nvia-up", {"dut": d_nvia_up}, timeout=180))
    B.append(Block("nvia-q3", {"client": c_nvia_q3}, timeout=120))
    B.append(Block("nvia-restore", {"dut": d_nvia_restore}, timeout=900))
    B.append(Block("k13-set", {"hosta": d_k13_set}, timeout=1200))
    B.append(Block("k13-enrol", {"hosta": blk_k13_enrol, "cliw": blk_k13_enrol, "cli1": blk_k13_enrol}, timeout=600))
    B.append(Block("k13-probe", {"cli1": blk_k13_probe, "cliw": blk_k13_probe}, timeout=300))
    B.append(Block("k10-set", {"hosta": blk_k10_set, "cliw": blk_k10_set}, timeout=1500))
    B.append(Block("k10-check", {"hosta": blk_k10_check, "cliw": blk_k10_check}, timeout=400))
    B.append(Block("k10-flip", {"hosta": d_k10_flip}, timeout=900))
    B.append(Block("k10-flip-check", {"hosta": blk_k10_flip_check}, timeout=400))
    return B
