#!/usr/bin/env python3
"""Phase X: cross-rig WireGuard with HA. Two sites on two rigs (DMZ_RIG_PROFILE=xrig, tests/rig/xrig/network.json), ids `X.<id>`.

    site A  the shared-ha rig's pair: hosta = sa-a, hostb = sa-b (HA with the WAN VIP, phase B's mode), cli1 = sa-cli behind them (192.168.17.0/24)
    site C  the main rig's hostc (standalone) with cli2 behind it (192.168.88.0/24)
    cliw    the main rig's coordinator (barriers, the services); the two client nets (10.77.9.0/24, 10.77.5.0/24) are routed to each other

Why the VIP mode and not phase W's shared WAN: the shared WAN needs the fake ISP (ispfix.py on sa-isp, which is not part of this run), and the
site tunnel's endpoint must be one address that moves with the master. The WAN VIP is that address (R-VPN-14, R-VPN-30).

S2S  a WireGuard site-to-site tunnel between the pair (listening on the VIP) and hostc, built with `dmzctl vpn site add` as in phase C
     X.S2S.*   the tunnel has a handshake on both ends, cli1 <-> cli2 over it (http, banner, a large packet), the policy denies the rest
     X.HA.*    a soft and then a hard failover of the pair under load from both sites: the outages stay within phase W's limits, the new master
               has a fresh handshake with hostc, the old one takes the address back
RW   cli2 is a road warrior of the pair: enrolled with dmz-client against the VIP, from cli2's main namespace (its LAN NIC is in netns `lan`,
     the site-to-site traffic uses that one)
     X.RW.*    enrolment, handshake, the LAN host behind the pair through the tunnel, the policy, the same after both failovers, the peer removed

Under HA both nodes must carry the same tunnel private keys (R-VPN-14): hosta applies first, the suite copies /etc/dmz/wg to hostb before hostb's
first apply, and again once the peers are in (the rig's coordinator carries the archive; this is a lab transfer, the operator copies the files).
The configuration of hostb is hosta's `vpn:` block.
"""
import base64
import copy
import os
import re
import threading
import time

import rigcfg
import suite_b as B
import suite_c as C
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta", "hostc": "cli2", "cli2": "hostc"}
NS = L.NETNS
VIP = L.VIP_WAN
SECRET = "righa-17"
S2S_PORT = rigcfg.S2S_PORT
SOFT_LIMIT = 20.0            # seconds, as phase W (SW4): a tunnel re-handshakes after the move
HARD_LIMIT = 30.0            # as phase W (SW5)
DOWN = 70                    # seconds hosta stays down: long enough for the new master to hold the VIP while the client's watchdog notices and re-handshakes
WATCH_THRESHOLD = 25         # dmz-client watch (Q-HA-7, decided 2026-10-31): a handshake older than this with data sent and nothing received is restarted
WATCH_INTERVAL = 5           # seconds between its looks at the counters
# Without the watchdog a road warrior does not re-handshake with the new master at all (runs 36 to 42: the outage lasted as long as hosta was down).
# With it the outage is the failover itself, plus up to one threshold and one interval before the watchdog acts, plus the handshake: the limit gets
# threshold + 10 s on top, as the owner's Q-HA-7 decision says (the watchdog's detection time plus a handshake).
RW_EXTRA = WATCH_THRESHOLD + 10
WINDOW = 150                 # seconds of one failover timeline
SITE = {"hosta": "A", "hostb": "A", "cli1": "A", "hostc": "C", "cli2": "C"}
TUN = {"A": "hostc", "C": "sa"}                                  # the site tunnel (and peer) name on each side's firewalls
ADDR = {"A": ("172.31.1.1/30", "172.31.1.2"), "C": ("172.31.1.2/30", "172.31.1.1")}      # (this end's address, the peer's ip)
REMOTE = {"A": "192.168.88.0/24", "C": "192.168.17.0/24"}      # what each side routes to the other
ENDPOINT = {"A": f"{L.ip_of('hostc')}:{S2S_PORT}", "C": f"{VIP}:{S2S_PORT}"}
RES = {"A": "192.168.17.50", "C": "192.168.88.50"}               # the reserved client of each site
NAME = {"A": "cli1", "C": "cli2"}                                # what its service calls itself
BIG = 1300                                                       # a ping payload that fits the tunnel's 1420 MTU (1328 on the wire) but not a short path
RULES = ["permit lan tcp/80,9000", "permit lan icmp"]            # the site policy both ways; tcp/22 stays denied
KEYS = "wg"                                                      # under /etc/dmz


# ------------------------------------------------------------------ helpers
def site(node):
    return SITE[node]


def other_site(node):
    return "C" if site(node) == "A" else "A"


def pack_keys():
    """/etc/dmz/wg as a base64 tar archive (modes kept), or None."""
    rc, out = L.sh(f"tar -C /etc/dmz -czpf - {KEYS} | base64 -w0")
    return out if rc == 0 and out else None


def install_keys(blob):
    """Replace /etc/dmz/wg with the archive (hostb takes hosta's keys)."""
    raw = base64.b64decode(blob)
    L.sh(f"rm -rf /etc/dmz/{KEYS}; mkdir -p /etc/dmz")
    import subprocess
    cp = subprocess.run(["tar", "-C", "/etc/dmz", "-xzpf", "-"], input=raw, capture_output=True)
    return cp.returncode == 0, cp.stderr.decode()[-200:]


def handshake_age(ns, iface):
    """Seconds since the last handshake of the tunnel's first peer, or None (never / no such tunnel)."""
    rc, out = L.sh(f"wg show {iface} latest-handshakes", ns=ns)
    if rc:
        return None
    ages = [time.time() - int(x.split()[-1]) for x in out.splitlines() if x.strip() and int(x.split()[-1] or 0) > 0]
    return min(ages) if ages else None


def wait_handshake(ns, iface, within, newer_than=None):
    """True once the tunnel has a handshake (newer_than: one that happened after this epoch time) within `within` seconds."""
    end = time.time() + within
    while time.time() < end:
        age = handshake_age(ns, iface)
        if age is not None and (newer_than is None or time.time() - age >= newer_than):
            return True
        time.sleep(1)
    return False


def diag(ctx, label):
    """Where do the site tunnel's packets go? Log the VRRP state, the peers' endpoints, handshakes, transfer and allowed IPs (no keys: only the single-field
    listings, never the full one, which starts with the private key), the routes and the counters of the site interface, in the tunnel namespace and the main one."""
    n = ctx.node
    if n not in ("hosta", "hostb", "hostc"):
        return
    iface = TUN[site(n)]
    cmds = [("ha state", "cat /run/dmz/ha.state 2>/dev/null; ip -br addr show | grep -E '10\\.77\\.(5|9)\\.'"),
            ("main routes", "ip route"),
            ("udp sockets on 51820/51821 (main ns, then ns remote) and UDP counters",
             "ss -ulnp | grep -E ':5182[01]\\b' ; echo '-- ns remote:'; ip netns exec remote ss -ulnp 2>&1 | head -4; echo '-- ns s2s:'; ip netns exec s2s ss -ulnp 2>&1 | head -4; "
             "nstat -az UdpInDatagrams UdpNoPorts UdpInErrors UdpRcvbufErrors 2>&1 | head -6"),
            ("main route to the partner", f"ip route get {ENDPOINT[site(n)].split(':')[0]}")]
    for name, cmd in cmds:
        print(f"::group::diag {label} {n}: {name}\n{L.sh(cmd, timeout=15)[1][-1500:]}\n::endgroup::", flush=True)
    for ns in ("s2s", "remote"):
        if n == "hostc" and ns == "remote":
            continue
        ifc = iface if ns == "s2s" else "wgr0"
        body = "".join(f"-- wg {w}\n{L.sh(f'wg show {ifc} {w}', ns=ns, timeout=15)[1][-800:]}\n"
                       for w in ("endpoints", "latest-handshakes", "transfer", "allowed-ips"))
        body += f"-- ip route\n{L.sh('ip route', ns=ns, timeout=15)[1][-800:]}\n-- ip -s link {ifc}\n{L.sh(f'ip -s link show {ifc}', ns=ns, timeout=15)[1][-800:]}"
        print(f"::group::diag {label} {n}: netns {ns} {ifc}\n{body}\n::endgroup::", flush=True)


def master_of(ctx):
    return B.ha_state(ctx.dut)[0] == "MASTER"


# ------------------------------------------------------------------ apply
def d_apply(ctx, build=None):
    """build(node, macs) -> the configuration (default phase X's; phase IP gives its own)."""
    t, n = ctx.t, ctx.node
    d = ctx.dut = L.DUT(n, t)
    if not d.prepare():
        ctx.broken = True
        return
    nics = ("ens18", "ens19") if n == "hostc" else ("ens18", "ens19", "ens20")
    macs = {nic: L.nic_mac(nic) for nic in nics}
    if n != "hostc":
        os.makedirs("/etc/dmz", exist_ok=True)
        os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
        with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
            fh.write(SECRET + "\n")
        os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
        with open(rigcfg.SYNC_KEY_FILE, "w") as fh:     # Q-HA-27
            fh.write(rigcfg.SYNC_KEY + "\n")
        os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    if n == "hostb":
        blob = ctx.sy.get("keys-first", timeout=900)
        ok, why = install_keys(blob) if blob else (False, "hosta sent no keys")
        t.rec("HA.keys-first", "PASS" if ok else "FAIL", f"hostb carries hosta's tunnel keys before its first apply {why}")
    cfg = ctx.data["base"] = (build or rigcfg.xrig)(n, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    if n == "hosta":
        have = os.path.exists(f"/etc/dmz/{KEYS}/wgr0/private.key")
        t.rec("HA.keys-made", "PASS" if have else "FAIL", "the apply created the road-warrior tunnel's key")
        ctx.sy.put("keys-first", pack_keys())
    if n != "hostc" and not L.pair_now(ctx, d):       # Q-HA-28: after the keys are handed over (hostb waits for them before its first apply, so pairing first would deadlock)
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")
    st = L.sh("systemctl is-active 'dmz-vpn@*'")[1]
    t.rec("K1.unit", "PASS" if "active" in st and "failed" not in st else "FAIL", f"dmz-vpn units: {st.split()}")


def w_prep(ctx):
    ctx.t.run("svc.cliw", lambda: (L.http_json(L.COORD_HOST, 8081) is not None, "the coordinator's services answer"))
    ctx.t.run("route.sa", lambda: (L.ping_stats(L.ip_of("hosta"), 2)[1] > 0,
                                   f"cliw reaches the other rig's sa-a ({L.ip_of('hosta')}) over the routed client nets"))


def d_haup(ctx):
    t, n = ctx.t, ctx.node
    if n == "hostc":
        return
    want = "MASTER" if n == "hosta" else "BACKUP"
    st = B.wait_state(ctx.dut, want, 60)
    t.rec("HA.state", "PASS" if st == want else "FAIL", f"{n} is {st} (want {want}: the primary preempts)")
    # the peer may still be applying or restarting its guard when this node reaches its state (runs 1513, 1523: one look, FAIL): up to 30 s
    ok, out, end = False, "", time.time() + 30
    while True:
        rc, out = ctx.dut.dmzctl(["ha", "status"])
        line = peer_line(out)
        ok = "reachable on" in line and "not reachable" not in line.lower()
        if ok or time.time() > end:
            break
        time.sleep(3)
    if not ok:
        print(f"--- dmzctl ha status on {n} (rc {rc}):\n{out.rstrip()}", flush=True)
    t.rec("HA.peer", "PASS" if ok else "FAIL", f"the peer answers on the HA link: {line or out.strip()[-160:]}")


def peer_line(out):
    """The `peer ... reachable on <dev>` line of `dmzctl ha status`: the judge looks at it alone (run 1555: a NOT elsewhere in the status failed a reachable peer)."""
    return next((ln.strip() for ln in out.splitlines() if ln.strip().startswith("peer") and "reachable" in ln.lower()), "")


# ------------------------------------------------------------------ clients
def c_clients(ctx):
    t, n = ctx.t, ctx.node
    s = site(n)
    c = ctx.cli = L.Client(n, t)
    t.run("client.ns", c.setup_ns)
    lease, secs = L.lease_retry("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS)
    c.lease = lease
    c.configure(lease)
    t.rec("lease", "PASS" if lease.ip == RES[s] else "FAIL", f"{n} got {lease.ip} after {secs:.0f}s (want {RES[s]})")
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name {NAME[s]} "
                            f"--bind {lease.ip} --http 80 --tcp 9000 --udp 5353 --hold 9002", ns=NS)
    t.rec("svc.client", "PASS" if ok else "FAIL", f"service {NAME[s]} on {lease.ip}")
    t.run("client.nat", lambda: (L.ping_stats(L.COORD_HOST, 3, ns=NS)[1] == 3, "the client reaches cliw through its firewall"))


# ------------------------------------------------------------------ road warrior enrolment (cli2 -> the pair's VIP)
def blk_rw_enrol(ctx):
    n = ctx.node
    if n == "hosta":
        C.d_enrol(ctx, "cli2")
        return
    if n != "cli2":
        return
    txt = C.enrol(ctx, "cli2", "hosta", extra=lambda s: s)
    if txt is None:
        return
    ctx.t.rec("RW.endpoint", "PASS" if f"{VIP}:51820" in txt else "FAIL", f"the client's config dials the WAN VIP {VIP}:51820 ({re.findall(r'Endpoint.*', txt)})")
    C.bring_up(ctx, tag="RW")
    ctx.data["tip"] = C.tunnel_ip()
    ok, out = L.systemd_run("rig-rw-watch", f"{' '.join(C.CLIENT_BIN)} watch {C.TUN} --threshold {WATCH_THRESHOLD} --interval {WATCH_INTERVAL}")
    ctx.t.rec("RW.watch", "PASS" if ok else "FAIL", f"dmz-client watch {C.TUN} runs in the background (threshold {WATCH_THRESHOLD} s, every {WATCH_INTERVAL} s)")


# ------------------------------------------------------------------ site to site
def d_s2s_add(ctx):
    n, d, t = ctx.node, ctx.dut, ctx.t
    if n == "hostb":
        return
    s = site(n)
    dummy = L.sh("wg genkey | wg pubkey")[1]
    addr, rip = ADDR[s]
    args = ["vpn", "site", "add", TUN[s], "--endpoint", ENDPOINT[s], "--pubkey", dummy, "--remote", REMOTE[s],
            "--address", addr, "--ip", rip, "--port", str(S2S_PORT)]
    ok = d.edit(args, "S2S.add")
    if ok:
        pol = ["vpn", "policy", "set", TUN[s], "--default", "deny", "--inbound-default", "deny"]
        for r in RULES:
            pol += ["--add-rule", r, "--add-inbound-rule", r]
        d.edit(pol, "S2S.policy")
    rc, out = d.dmzctl(["vpn", "key", "show-public", TUN[s]])
    key = out.splitlines()[0].strip() if rc == 0 and out else None
    t.rec("S2S.key", "PASS" if key and len(key) == 44 else "FAIL", f"this site's tunnel public key: {key}")
    ctx.sy.put(f"s2s-key-{s}", key)


def d_s2s_key(ctx):
    n, d, t = ctx.node, ctx.dut, ctx.t
    if n == "hostb":
        return
    s = site(n)
    key = ctx.sy.get(f"s2s-key-{other_site(n)}", timeout=240)
    if not key:
        t.rec("S2S.peerkey", "FAIL", "no public key from the other site")
        return

    def f(c):
        for g in c["vpn"].values():
            for tn in g.get("tunnels", []):
                if tn["name"] == TUN[s]:
                    for p in tn["peers"]:
                        p["public_key"] = key
    d.mutate("S2S.key", f, tags="vpn")


def d_ha_sync(ctx):
    """hostb becomes hosta's twin as far as the VPN goes: its tunnel keys (wgr0 and the site tunnel), then its `vpn:` block (peers, site, policy)."""
    n, t = ctx.node, ctx.t
    if n == "hosta":
        cfg = ctx.dut.load()
        ctx.sy.put("vpn-block", cfg["vpn"])
        ctx.sy.put("keys-final", pack_keys())
    elif n == "hostb":
        blk, blob = ctx.sy.get("vpn-block", timeout=600), ctx.sy.get("keys-final", timeout=600)
        if not blk or not blob:
            t.rec("HA.sync", "FAIL", "hosta sent no vpn block or keys")
            return
        ok, why = install_keys(blob)
        t.rec("HA.keys", "PASS" if ok else "FAIL", f"hostb carries hosta's tunnel keys {why}")

        def f(c):
            c["vpn"] = copy.deepcopy(blk)
        ctx.dut.mutate("HA.vpn", f)
        ok = all(os.path.exists(f"/etc/dmz/{KEYS}/{x}/private.key") for x in ("wgr0", TUN["A"]))
        t.rec("HA.sync", "PASS" if ok and L.sh("ip netns list")[1].count("s2s") else "FAIL", "hostb has the same keys and the site tunnel's namespace")


def d_ha_same(ctx):
    """Both nodes of the pair have the same public keys for the road-warrior tunnel and the site tunnel (R-VPN-14)."""
    n, t = ctx.node, ctx.t
    if n not in ("hosta", "hostb"):
        return
    keys = {x: (ctx.dut.dmzctl(["vpn", "key", "show-public", x])[1].splitlines() or [""])[0].strip() for x in ("wgr0", TUN["A"])}
    ctx.sy.put(f"pubkeys-{n}", keys)
    peer = ctx.sy.get(f"pubkeys-{'hostb' if n == 'hosta' else 'hosta'}", timeout=240)
    t.rec("HA.same-keys", "PASS" if peer == keys and all(len(v) == 44 for v in keys.values()) else "FAIL",
          f"public keys equal on both nodes: {keys == peer}")


# ------------------------------------------------------------------ probes
def probe_s2s(ctx, tag="S2S"):
    t, n = ctx.t, ctx.node
    s, o = site(n), other_site(n)
    target = RES[o]
    time.sleep(3)
    L.ping_stats(target, 3, ns=NS, src=RES[s])
    j = L.http_json(target, 80, ns=NS, src=RES[s], timeout=5)
    t.rec(f"{tag}.http", "PASS" if (j or {}).get("service") == NAME[o] else "FAIL",
          f"{n} ({RES[s]}) -> {target}:80 across the site tunnel: {j}")
    banner = L.tcp_banner(target, 9000, ns=NS, src=RES[s])
    t.rec(f"{tag}.banner", "PASS" if banner else "FAIL", f"tcp/9000 banner across the tunnel: {banner!r}")
    t.rec(f"{tag}.icmp", "PASS" if L.ping_stats(target, 3, ns=NS, src=RES[s])[1] == 3 else "FAIL", "ping across the tunnel (the policy permits icmp)")
    rc, out = L.sh(f"ping -n -q -c 3 -i 0.3 -W 2 -M do -s {BIG} -I {RES[s]} {target}", ns=NS)
    t.rec(f"{tag}.big", "PASS" if rc == 0 else "FAIL", f"a {BIG}-byte payload (do not fragment) crosses the tunnel: {out.splitlines()[-1] if out else out}")
    t.rec(f"{tag}.policy", "PASS" if L.tcp_probe(target, 22, timeout=3, ns=NS, src=RES[s]) == "dropped" else "FAIL",
          "tcp/22 across the tunnel is denied by the policy")


def blk_s2s_probe(ctx, tag="S2S"):
    n = ctx.node
    if n in ("hosta", "hostb", "hostc") and tag == "S2S":
        diag(ctx, "s2s-probe")                  # before the probes: hostb is the backup and must not hold the site peer (Q-HA-6)
    if n in ("cli1", "cli2"):
        probe_s2s(ctx, tag)
    elif n in ("hosta", "hostc") and tag == "S2S":
        ctx.t.rec("S2S.handshake", "PASS" if wait_handshake("s2s", TUN[site(n)], 15) else "FAIL",
                  f"{n}: the site tunnel {TUN[site(n)]} has a handshake")
        rc, out = ctx.dut.dmzctl(["vpn", "status"])
        ctx.t.rec("S2S.status", "PASS" if rc == 0 and TUN[site(n)] in out else "FAIL", out[-200:].replace("\n", " | "))


def blk_rw_probe(ctx, tag="RW"):
    t, n = ctx.t, ctx.node
    if n == "hosta":
        t.rec(f"{tag}.handshake-srv", "PASS" if wait_handshake("remote", "wgr0", 15) else "FAIL", "the pair's master has a handshake with cli2")
        return
    if n != "cli2":
        return
    target = RES["A"]
    ok = C.wg_handshake(within=10)
    t.rec(f"{tag}.handshake", "PASS" if ok else "FAIL", "cli2's tunnel to the VIP has a handshake")
    j = L.http_json(target, 80, timeout=5)
    t.rec(f"{tag}.http", "PASS" if (j or {}).get("service") == "cli1" else "FAIL",
          f"cli2 (road warrior) -> sa-cli {target}:80 through the tunnel to the VIP: {j}")
    t.rec(f"{tag}.icmp", "PASS" if L.ping_stats(target, 3)[1] == 3 else "FAIL", "ping the LAN host through the tunnel")
    t.rec(f"{tag}.policy", "PASS" if L.tcp_probe(target, 9000, timeout=3) == "dropped" else "FAIL",
          "tcp/9000 is not in the road-warrior policy (22 and 80 only): dropped")
    t.rec(f"{tag}.gateway", "PASS" if L.ping_stats("10.99.0.1", 2)[1] > 0 else "FAIL", "the tunnel's own address answers")


def after(tag):
    """The probes again after a failover (ids `<tag>.S2S.*`, `<tag>.RW.*`)."""
    def run(ctx):
        if ctx.node in ("cli1", "cli2"):
            blk_s2s_probe(ctx, f"{tag}.S2S")
        if ctx.node in ("hosta", "cli2"):
            blk_rw_probe(ctx, f"{tag}.RW")
    return run


# ------------------------------------------------------------------ failover
def timeline(ctx, label, start_fn, end_fn, limit):
    """WINDOW seconds: baseline, take hosta down, hostb carries the pair's addresses, bring hosta back (preempt). cli1 and cli2 probe across the
    site tunnel, cli2 also through the road-warrior tunnel; the outage of each must stay under `limit`."""
    t, n = ctx.t, ctx.node
    probers = []
    if n == "cli1":
        probers.append(("s2s-from-a", L.Prober(lambda: (L.http_json(RES["C"], 80, timeout=1, ns=NS, src=RES["A"]) or {}).get("service") or None, 0.25, ns=NS)))
    if n == "cli2":
        probers.append(("s2s-from-c", L.Prober(lambda: (L.http_json(RES["A"], 80, timeout=1, ns=NS, src=RES["C"]) or {}).get("service") or None, 0.25, ns=NS)))
        probers.append(("rw", L.Prober(lambda: (L.http_json(RES["A"], 80, timeout=1) or {}).get("service") or None, 0.25)))
    for _, p in probers:
        p.start()
    t0 = time.time()
    kick = None
    if n == "cli2":
        kick = L.Prober(lambda: "up" if L.ping_stats(RES["A"], 1, wait=1)[1] else None, 1.0)   # keeps the road warrior's tunnel carrying traffic: a LAN host
        # behind the pair, not the tunnel's own address (a node that lost the VIP still answers that one, which hid the dead path from the watchdog, run 43)
        kick.start()
        wglog = []
        L.sh("rm -f /tmp/xr-cli2.txt; (timeout 150 tcpdump -nn -l -i ens18 'udp and dst port 51820' > /tmp/xr-cli2.txt 2>&1 &); sleep 1", timeout=20)
        def _wglog():
            while time.time() - t0 < WINDOW - 5:
                o = L.sh("for w in latest-handshakes endpoints transfer; do wg show wgr0 $w 2>&1; done | tr '\\t\\n' '  '", timeout=10)[1].strip()
                wglog.append(f"+{time.time() - t0:.0f}s {o[-200:]}")
                time.sleep(5)
        threading.Thread(target=_wglog, daemon=True).start()
    if n == "hosta":
        time.sleep(10)
        start_fn(ctx)
        time.sleep(DOWN)
        diag(ctx, f"{label}-down")
        st = B.ha_state(ctx.dut)[0]
        t.rec(f"{label}.hosta-state", "PASS" if st in ("BACKUP", "FAULT", "STOP", None) else "FAIL", f"hosta after taking it down: {st}")
        back = time.time() - 2       # the handshake follows the address (the peers are re-added when hosta becomes MASTER): stamp before it returns
        end_fn(ctx)
        B.wait_state(ctx.dut, "MASTER", 40)
        diag(ctx, f"{label}-preempt")
        t.rec(f"{label}.preempt", "PASS" if B.ha_state(ctx.dut)[0] == "MASTER" else "FAIL", "hosta took the addresses back (preempt)")
        t.rec(f"{label}.handshake-back", "PASS" if wait_handshake("s2s", TUN["A"], limit + 5, newer_than=back) else "FAIL",
              "hosta has a fresh handshake with hostc after taking the address back")
    elif n == "hostb":
        # what reaches this node while it is MASTER: ARP (does the router learn the VIP?) and the road warrior's WireGuard port
        L.sh("rm -f /tmp/xr-dump.txt /tmp/xr-veth.txt; (timeout 140 tcpdump -nn -l -e -i ens18 'arp or udp port 51820' > /tmp/xr-dump.txt 2>&1 &); "
             "(timeout 140 tcpdump -nn -l -i vh-remote 'udp port 51820' > /tmp/xr-veth.txt 2>&1 &); sleep 1", timeout=20)
        time.sleep(26)
        st = B.ha_state(ctx.dut)[0]
        t.rec(f"{label}.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} while hosta is down")
        diag(ctx, f"{label}-takeover")
        moved = t0 + 10 - 8          # hosta went down here (this node's clock of the barrier differs by a few seconds: 8 s of slack)
        t.rec(f"{label}.handshake-site", "PASS" if wait_handshake("s2s", TUN["A"], limit + 5, newer_than=moved) else "FAIL",
              "the new master has a fresh handshake with hostc (same key, the VIP moved)")
        # cli2 keeps pinging through the tunnel (the `kick` prober), so the road warrior re-handshakes with the new master within WireGuard's
        # rekey timers; wait up to the limit plus the 15 s of REKEY_TIMEOUT + KEEPALIVE_TIMEOUT
        ok = wait_handshake("remote", "wgr0", limit + RW_EXTRA, newer_than=moved)
        if not ok:
            diag(ctx, f"{label}-no-rw-handshake")
        t.rec(f"{label}.handshake-rw", "PASS" if ok else "FAIL", "the new master has a fresh handshake with the road warrior (cli2 drives traffic)")
        time.sleep(max(0, DOWN + 10 + 8 - (time.time() - t0)))      # until hosta is about to return: the capture covers all of hostb's time as MASTER
        out = L.sh("echo \"handshake initiations (148 bytes) from cli2: $(grep -c 'UDP, length 148' /tmp/xr-dump.txt), responses sent (92 bytes): $(grep -c 'UDP, length 92' /tmp/xr-dump.txt)\"; grep -c 'UDP' /tmp/xr-dump.txt; grep -c -i 'arp' /tmp/xr-dump.txt; grep -i 'arp' /tmp/xr-dump.txt | head -12 | cut -c1-200; "
                   "grep UDP /tmp/xr-dump.txt | awk '{print $1, $NF, $(NF-3)}' | head -60", timeout=20)[1]
        out2 = L.sh("echo '-- on vh-remote (udp/51820 packets, count):'; grep -c UDP /tmp/xr-veth.txt; grep UDP /tmp/xr-veth.txt | head -4 | cut -c1-160; "
                    "echo '-- sysctl'; sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.ens18.rp_filter net.ipv4.conf.vh-remote.rp_filter 2>&1; "
                    "echo '-- nft rules naming the road-warrior port, the namespace veth or dnat'; nft -a list ruleset 2>&1 | grep -n -i -E '51820|dnat|vh-remote' | head -20 | cut -c1-200; "
                    "echo '-- conntrack udp/51820'; conntrack -L -p udp 2>&1 | grep 51820 | head -6; echo '-- vh-remote counters'; ip -s link show vh-remote 2>&1 | head -8; "
                    "echo '-- listening udp in the remote namespace'; ip netns exec remote ss -ulnp 2>&1 | head -5", timeout=30)[1]
        print(f"::group::capture {label} hostb: the road warrior's packets past ens18\n{out2}\n::endgroup::", flush=True)
        print(f"::group::capture {label} hostb: ens18 ARP and udp/51820 while MASTER (counts: udp, arp)\n{out}\n::endgroup::", flush=True)
        time.sleep(max(0, WINDOW - (time.time() - t0)))
        t.rec(f"{label}.back", "PASS" if B.wait_state(ctx.dut, "BACKUP", 30) == "BACKUP" else "FAIL", "hostb went back to BACKUP")
    else:
        if n == "hostc":
            time.sleep(28)
            diag(ctx, f"{label}-hosta-down")
            time.sleep(10 + DOWN + 10 - 28)
            diag(ctx, f"{label}-hosta-back")
        time.sleep(max(0, WINDOW - (time.time() - t0)))
    time.sleep(max(0, WINDOW - (time.time() - t0)))
    if n == "cli2":
        out = L.sh("echo \"cli2 sent to the VIP: $(grep -c UDP /tmp/xr-cli2.txt) packets; handshake initiations (148): $(grep -c 'length 148' /tmp/xr-cli2.txt)\"; "
                   "grep UDP /tmp/xr-cli2.txt | awk '{split($1,a,\":\"); b=int((a[2]*60+a[3])/5)*5; n[b\" \"$NF]++} END {for (k in n) print k, n[k]}' | sort -n | head -80", timeout=20)[1]
        print(f"::group::cli2 packets to the VIP over its ens18 ({label}): 5 s bucket, length, count\n{out}\n::endgroup::", flush=True)
        print("::group::cli2 road-warrior tunnel counters every 5 s (latest-handshake epoch, endpoint, rx tx)\n" + "\n".join(wglog) + "\n::endgroup::", flush=True)
    if kick:
        kick.stop()
        kick.join(timeout=5)
    for name, p in probers:
        p.stop()
        p.join(timeout=5)
        outs = p.outages()
        worst = max((ln for _, ln in outs), default=0.0)
        cnt = len(p.records)
        lim = limit + RW_EXTRA if name == "rw" else limit
        t.rec(f"{label}.{name}.outage", "PASS" if worst < lim and cnt > 100 else "FAIL",
              f"{cnt} probes, longest outage {worst:.1f}s (want < {lim:.0f} s), gaps {[(round(s), round(ln, 1)) for s, ln in outs]}")


def blk_failover_soft(ctx):
    timeline(ctx, "HA.soft", B.soft_start, B.soft_end, SOFT_LIMIT)


def blk_failover_hard(ctx):
    timeline(ctx, "HA.hard", B.hard_start, B.hard_end, HARD_LIMIT)


# ------------------------------------------------------------------ the road warrior leaves
def blk_rw_clean(ctx):
    t, n = ctx.t, ctx.node
    if n == "hosta":
        ok = ctx.dut.edit(["vpn", "client", "rm", "cli2"], "RW.rm")
        rc, out = ctx.dut.dmzctl(["vpn", "client", "list"])
        t.rec("RW.removed", "PASS" if ok and "cli2" not in out else "FAIL", f"cli2 is no longer a client: {out[-120:]!r}")
    elif n == "cli2":
        print("::group::dmz-client watch log (restarts it made)\n" + L.sh("journalctl -u rig-rw-watch.service --no-pager -o cat | tail -40")[1] + "\n::endgroup::", flush=True)
        L.sh("systemctl stop rig-rw-watch.service 2>/dev/null; systemctl reset-failed rig-rw-watch.service 2>/dev/null")
        time.sleep(8)
        t.rec("RW.cut", "PASS" if L.ping_stats(RES["A"], 2, wait=1)[1] == 0 else "FAIL", "after its peer was removed the tunnel carries nothing")
        L.sh("ip link del wgr0 2>/dev/null")
        t.rec("RW.down", "PASS" if L.sh("ip link show wgr0")[0] != 0 else "FAIL", "the client's interface is gone")


def blocks():
    B_ = []
    B_.append(Block("apply", {"dut": d_apply, "wan": w_prep}, timeout=2400))
    B_.append(Block("ha-up", {"dut": d_haup}, timeout=300))
    B_.append(Block("clients", {"client": c_clients}, timeout=400))
    B_.append(Block("rw-enrol", {"hosta": blk_rw_enrol, "cli2": blk_rw_enrol}, timeout=900))
    B_.append(Block("s2s-add", {"dut": d_s2s_add}, timeout=1500))
    B_.append(Block("s2s-key", {"dut": d_s2s_key}, timeout=900))
    B_.append(Block("ha-sync", {"hosta": d_ha_sync, "hostb": d_ha_sync}, timeout=1500))
    B_.append(Block("ha-same", {"hosta": d_ha_same, "hostb": d_ha_same}, timeout=300))
    B_.append(Block("s2s-probe", {"cli1": blk_s2s_probe, "cli2": blk_s2s_probe, "hosta": blk_s2s_probe, "hostb": blk_s2s_probe, "hostc": blk_s2s_probe}, timeout=300))
    B_.append(Block("rw-probe", {"hosta": blk_rw_probe, "cli2": blk_rw_probe}, timeout=300))
    B_.append(Block("failover-soft", {"hosta": blk_failover_soft, "hostb": blk_failover_soft, "cli1": blk_failover_soft,
                                       "cli2": blk_failover_soft, "hostc": blk_failover_soft, "cliw": blk_failover_soft}, timeout=400))
    B_.append(Block("after-soft", {"cli1": after("soft"), "cli2": after("soft"), "hosta": after("soft")}, timeout=300))
    B_.append(Block("failover-hard", {"hosta": blk_failover_hard, "hostb": blk_failover_hard, "cli1": blk_failover_hard,
                                       "cli2": blk_failover_hard, "hostc": blk_failover_hard, "cliw": blk_failover_hard}, timeout=400))
    B_.append(Block("after-hard", {"cli1": after("hard"), "cli2": after("hard"), "hosta": after("hard")}, timeout=300))
    B_.append(Block("rw-clean", {"hosta": blk_rw_clean, "cli2": blk_rw_clean}, timeout=600))
    return B_
