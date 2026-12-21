#!/usr/bin/env python3
"""Phase M: the integration mesh (tests/rig/mesh.py, profile DMZ_RIG_PROFILE=mesh, workflow rig-mesh-suite.yml). Ids `M.<id>`.

Three sites, one WireGuard mesh, two Hurricane Electric tunnels:

    rig-1   vip-ha   hosta, hostb (LAN 10.50.17.0/24, WAN VIP 10.77.5.170), cli1 behind them. HE tunnel 1 (local = the VIP).
    rig-2   single   hostc (LAN 10.200.17.0/24, WAN 10.77.5.162), cli2 behind it. cliw (10.77.5.165) is the coordinator.
    rig-sa  shared-ha sa-a, sa-b (LAN 10.100.17.0/24, the lease 10.77.9.170 that sa-isp hands out), sa-cli behind them. HE tunnel 2.

The site-to-site links (mesh.S2S_LINKS): rig-1 <-> rig-2, rig-1 <-> rig-sa, rig-2 <-> rig-sa, each on its own port (51841 to 51843). The sync link
10.254.0.0/30 is identical on both HA pairs and in no tunnel: it is never routed (M.iso checks it).

Blocks (each runs on every node, and a barrier separates them):
    isp        sa-isp: the fake ISP for the shared WAN (ispfix --profile sa): one MAC, the lease 10.77.9.170 from 10.77.9.164
    apply      the five DUTs apply their configs; each HA pair's primary creates the tunnel keys and the secondary takes them before its first apply
               (the lab shortcut of the xrig suite: an operator copies them; the automatic sync is Q-HA-8, not built)
    ha         the pairs' VRRP states; sa-a holds the lease 10.77.9.170 on wan0
    peers      each DUT publishes its tunnels' public keys and adds the site peers with `dmzctl vpn site add`
    clients    cli1, cli2, sa-cli take their LAN addresses (10.50.17.21, 10.200.17.21, 10.100.17.21) and the routes to the other LANs
    lan        the clients reach each other's LAN address across the mesh (ICMP)
    ipv6       cli1 and sa-cli have a global address from their site's routed /64 (the HE tunnel's)
    iso        the sync link 10.254.0.0/30 is not routed: a node cannot reach the other pair's sync address
    doctor     `dmzctl doctor` on every DUT: exit 0 or 1 (1 when the peer's key comparison is not set up)
    v6assign   (M only) the LAN /64 is carved by `ipv6.assign: 0` from `wan.ipv6.tunnel.routed` (R-V6-13): applied config, RA prefix in the networkd file, node address
    v6route    (M only) an IPv6 static route (R-RT-5) is in the table, carries traffic to a host behind the client's ::50 and survives a re-apply
    v6s2s      (M only) the rig-1 <-> rig-sa site tunnel is dual-stack (R-VPN-32): AllowedIPs carry the peer's routed /64 and cli1 and sa-cli reach each other over IPv6
    harness    cliw asks the ICMP harness (10.12.1.19, no key) to ping the HE pinholes: they must answer; the harness is outside, so this is the
               internet side of each HE tunnel. Needs cliw to reach 10.12.1.19.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

import hesecrets as HS
import rigcfg
import rigtime
import suite_b as B
import suite_x as X
import irttblocks as IB
import irttflow as IF
import suitelib as L
from suitelib import Block
import mesh as M

HERE = os.path.dirname(os.path.abspath(__file__))
NODES = ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"]
DUTS = ["hosta", "hostb", "hostc", "sa-a", "sa-b"]
HA_PAIRS = {"rig1": ("hosta", "hostb"), "sa": ("sa-a", "sa-b")}
PRIMARY = {"rig1": "hosta", "rig2": "hostc", "sa": "sa-a"}           # the node whose keys the site's peers see
RT = {"hosta": ("rig1", "hosta"), "hostb": ("rig1", "hostb"), "hostc": ("rig2", "hostc"), "sa-a": ("sa", "hosta"), "sa-b": ("sa", "hostb")}
SITE_OF_CLIENT = {"cli1": "rig1", "cli2": "rig2", "sa-cli": "sa"}
SITE_OF_NODE = {"hosta": "rig1", "hostb": "rig1", "hostc": "rig2", "sa-a": "sa", "sa-b": "sa"}
ENDPOINT_IP = {"rig1": "10.77.5.170", "rig2": "10.77.5.162", "sa": "10.77.9.170"}
LAN = {"rig1": "10.50.17", "rig2": "10.200.17", "sa": "10.100.17"}
CLIENT_LAN = {"cli1": ("10.50.17.21", "10.50.17.1"), "cli2": ("10.200.17.21", "10.200.17.1"), "sa-cli": ("10.100.17.21", "10.100.17.1")}
PROBES = {"cli1": ["10.200.17.21", "10.100.17.21"], "cli2": ["10.50.17.21", "10.100.17.21"], "sa-cli": ["10.50.17.21", "10.200.17.21"]}
def _v6pre(routed):
    """'2001:db8:b:659::/64' -> '2001:db8:b:659:' (the routed /64's prefix as the clients' addresses start)."""
    return routed.split("/")[0].rstrip(":") + ":"


V6 = {"cli1": _v6pre(rigcfg.HE["routed_64"]), "sa-cli": _v6pre(M.HE_SA["routed_64"])}   # the routed /64 prefix each site's clients get
PINHOLE_HOST = {c: p + ":50" for c, p in V6.items()}                                   # the pinhole's host in that /64
PINHOLES = {"rig1": PINHOLE_HOST["cli1"], "sa": PINHOLE_HOST["sa-cli"]}                 # the HE pinholes, one per site (ICMP from outside)
V6_SITES = {"rig1": rigcfg.HE["routed_64"], "sa": M.HE_SA["routed_64"]}                 # the sites with a routed /64 (rig-2 has no IPv6): site -> its routed /64
V6_CLIENT = {"rig1": "cli1", "sa": "sa-cli"}
V6_PHASE = "M"      # the IPv6 features (assign, static route, dual-stack site peers) are configured and probed in phase M only; F, G, P and Q reuse the other blocks unchanged
HARNESS = "http://10.12.1.19:3001"


# ------------------------------------------------------------------ pure judges for the IPv6 blocks (tests/test_rig_mesh_v6.py)
def v6_pre(routed):
    """'2001:db8:b:659::/64' -> '2001:db8:b:659' (what `::50` is appended to)."""
    return routed.split("/")[0].rstrip(":")


def judge_assign(cfg, routed):
    """R-V6-13: the node's applied config carves its LAN /64 by `assign` from `routed` (no explicit `prefix`)? -> (ok, detail); (None, why) when it was
    applied without the feature (a run that did not set MESH_V6)."""
    wan = ((cfg.get("wan") or {}).get("ipv6") or {}).get("tunnel") or {}
    lan = (cfg.get("lan") or {}).get("ipv6") or {}
    if "assign" not in lan and "routed" not in wan:
        return None, "the node was applied without wan.ipv6.tunnel.routed / lan.ipv6.assign"
    if wan.get("routed") != [routed]:
        return False, f"wan.ipv6.tunnel.routed is {wan.get('routed')!r}, want [{routed!r}]"
    if lan.get("assign") != 0 or "prefix" in lan:
        return False, f"lan.ipv6 is {lan!r}: want assign: 0 and no prefix"
    return True, f"routed [{routed}] and lan.ipv6.assign 0 (slot 0 of {routed})"


def judge_networkd_prefix(text, routed):
    """The LAN .network file advertises the carved /64 (a `Prefix=` line in its [IPv6Prefix] section, R-V6-13: the same text as the explicit prefix)."""
    lines = [ln.strip() for ln in (text or "").splitlines()]
    return f"Prefix={routed}" in lines


def judge_radvd_prefix(text, routed):
    """An HA pair's RA comes from radvd (networkd does not send it with `ha:`, R-V6-13, render/radvd.go): a `prefix <routed> {` block in /etc/radvd.conf."""
    return any(ln.strip().startswith(f"prefix {routed} ") for ln in (text or "").splitlines())


def wg_transfer(out):
    """`wg show <tunnel> transfer` -> (rx, tx) summed over the peers (lines `<pubkey>\t<rx>\t<tx>`)."""
    rx = tx = 0
    for ln in (out or "").splitlines():
        f = ln.split()
        if len(f) >= 3 and f[-1].isdigit() and f[-2].isdigit():
            rx += int(f[-2])
            tx += int(f[-1])
    return rx, tx


def judge_transfer_grew(before, after, minimum):
    """The site tunnel's byte counters grew in both directions by at least `minimum` (a ping and its answer crossed it; a persistent keepalive is 32
    bytes every 25 s, far below the minimum over the test window)."""
    b, a = wg_transfer(before), wg_transfer(after)
    return a[0] - b[0] >= minimum and a[1] - b[1] >= minimum


DIAG_V6_DUT = ["ip -6 route", "ip -6 neigh", "nft list ruleset 2>&1 | grep -n -E 'ip6|icmpv6' | head -60"]
DIAG_V6_NS = ["ip -n remote -6 route", "ip -n remote -6 neigh", "ip -n remote -6 -br addr", "ip netns exec remote nft list ruleset",
              "ip netns exec remote wg show all transfer"]
DIAG_V6_CLIENT = ["ip -6 route", "ip -6 neigh", "ip -6 -br addr"]


def print_diag(n, why, cmds):
    """Evidence at the moment of a failed IPv6 check: each command's output, grouped in the job log (no key material: wg shows public keys only)."""
    for c in cmds:
        print(f"::group::diag {n} ({why}): {c[:70]}\n{L.sh(c, timeout=30)[1][-2500:]}\n::endgroup::", flush=True)


def judge_route(out, dest, via):
    """`ip -6 route show <dest>` lists the static route through `via` (R-RT-5)."""
    return any(ln.startswith(dest) and f"via {via} " in ln + " " for ln in (out or "").splitlines())


def judge_allowed_ips(out, prefix):
    """`wg show <tunnel> allowed-ips` lists `prefix` for a peer (R-VPN-32: AllowedIPs carry the IPv6 network)."""
    return any(prefix in ln.split()[1:] for ln in (out or "").splitlines())
PARTNERS = {}


def macs_of(nics=("ens18", "ens19", "ens20", "ens21")):
    out = {}
    for nic in nics:
        try:
            out[nic] = L.nic_mac(nic)
        except Exception:                                   # noqa: BLE001
            pass
    return out


def tunnels_of(node):
    """The site tunnels a DUT carries: [(my tunnel, my transit, peer site, peer tunnel, peer transit, port)]."""
    site, logical = RT[node]
    out = []
    for idx in M.NODE_LINKS[site].get(logical, []):
        name, a_rig, b_rig, a_tun, b_tun, transit_a, port = M.S2S_LINKS[idx]
        h1, h2 = transit_a.split("/")[0], transit_a.split("/")[0].rsplit(".", 1)[0] + ".2"
        if M.SIDE[(site, idx)] == "a":
            out.append((a_tun, h1, b_rig, b_tun, h2, port))
        else:
            out.append((b_tun, h2, a_rig, a_tun, h1, port))
    return out


def ha_secret_files(node):
    """The HA secret and (on the shared WAN) the sync key, root-only, written before the first apply (as xrig does)."""
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(X.SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    if node.startswith(("sa-", "host")):                 # Q-HA-27: every HA pair has the key (R-VAL-441); hostc is single but harmless
        os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
        with open(rigcfg.SYNC_KEY_FILE, "w") as fh:
            fh.write(rigcfg.SYNC_KEY + "\n")
        os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)


def config_of(node):
    """This DUT's config with its real MACs. The rig-1 and rig-2 builders run under the mesh profile (the same addresses as the main rig); the
    sa builders need the sa profile, so they are built in a child process under DMZ_RIG_PROFILE=sa."""
    macs = macs_of()
    if node.startswith("sa-"):
        import json as _json
        env = dict(os.environ, DMZ_RIG_PROFILE="sa")
        cp = subprocess.run([sys.executable, M.__file__, "--dump-one", node, "--macs", _json.dumps(macs)],
                            capture_output=True, text=True, env=env, timeout=120)
        if cp.returncode:
            raise RuntimeError(f"the sa config failed: {cp.stderr[-300:]}")
        return _json.loads(cp.stdout)
    return M.config_for(node, macs)


# ------------------------------------------------------------------ blocks
def m_isp(ctx):
    t = ctx.t
    rc, out = L.sh(f"{sys.executable} {L.STATE}/bin/ispfix.py setup --profile sa --mac {rigcfg.SHARED_MAC} --nic ens19 --mode fixed", timeout=180)
    t.rec("M.isp.up", "PASS" if rc == 0 else "FAIL", f"the fake ISP on sa-isp serves 10.77.9.170 (profile sa): {out[-200:]}")
    ok, detail = rigtime.setup()      # R-TIME-15: sa-isp is the time source of rig-sa (its DUTs' `time.servers`); the mesh coordinator is cliw, not sa-isp
    t.rec("M.isp.time", "PASS" if ok else "FAIL", f"sa-isp serves time to rig-sa: {detail}")


def m_apply(ctx):
    t, n = ctx.t, ctx.node
    d = ctx.dut = L.DUT(n, t)
    if not d.prepare():
        ctx.broken = True
        return
    if n in ("hosta", "hostb", "sa-a", "sa-b"):
        ha_secret_files(n)
    if n in ("sa-a", "sa-b"):            # tunnel 2 is on the shared-WAN pair: its update password goes to /etc/dmz/he/update.secret (the rollback wipes /etc/dmz, hesecrets.py)
        he_on = L.suite_opt("he", "off").lower() == "on"
        word, why = HS.judge(M.HE_SA, he_on)
        if word != "PASS" or he_on:
            t.rec("M.he.values", word, f"{n}: {why}")
        if he_on and word == "PASS":
            ok, why = HS.install_update_secret("he_sa")
            t.rec("M.he.secret", "PASS" if ok else "FAIL", f"{n}: {why}")
    if n == "hostb" or n == "sa-b":
        key = "keys-rig1" if n == "hostb" else "keys-sa"
        blob = ctx.sy.get(key, timeout=1200)
        ok, why = X.install_keys(blob) if blob else (False, f"{key} missing")
        t.rec("M.keys-first", "PASS" if ok else "FAIL", f"{n} takes its pair's tunnel keys before its first apply {why}")
    if ctx.phase == V6_PHASE:
        os.environ["MESH_V6"] = "1"      # mesh.with_s2s: ipv6.assign from tunnel.routed and a static IPv6 route (the sa builders run in a child that inherits it)
    cfg = ctx.data["base"] = config_of(n)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    if n in ("hosta", "sa-a"):
        have = os.path.exists("/etc/dmz/wg")
        t.rec("M.keys-made", "PASS" if have else "FAIL", f"the first apply on {n} made the tunnel keys")
        ctx.sy.put("keys-rig1" if n == "hosta" else "keys-sa", X.pack_keys())
    rc, out, _ = d.ansible()
    ok2 = rc == 0 and "changed=0" in out
    why = ""
    if not ok2:
        # Diagnostics: what the second apply did (the output lines are the changes it reported).
        print(f"--- M.C2 second apply on {n}: rc={rc}, output follows ---\n{out[-4000:]}\n--- end M.C2 output ---", flush=True)
        why = f" (rc={rc}: {out.strip()[-300:]!r})"
    t.rec("M.C2", "PASS" if ok2 else "FAIL", f"second apply on {n} changes nothing{why}")


V6_MASTERS = ("hosta", "sa-a")
CLIENT_DUT = {"cli1": "hosta", "sa-cli": "sa-a"}      # the client of each site and the MASTER that carries its site tunnel
MIN_TUNNEL_BYTES = 400                                # 3 echo requests and answers are about 136 B each way with WireGuard framing; keepalives add 32 B per 25 s
ROLE_WANT = {"hosta": "MASTER", "hostb": "BACKUP", "sa-a": "MASTER", "sa-b": "BACKUP"}


def m_ha(ctx):
    t, n = ctx.t, ctx.node
    if n not in ("hosta", "hostb", "sa-a", "sa-b"):
        return
    want = ROLE_WANT[n]
    # A-4d: wait on the daemon's readiness answer (applied, units up, HA settled), then read the role once; the old 120 s poll of the role is the fallback
    # when this build has no `dmzctl converged`
    ok, why = L.wait_converged(ctx.dut, 120)
    st = B.wait_state(ctx.dut, want, 120 if ok is None else 15)
    note = {True: " (converged)", False: " (not converged: " + " | ".join(why.splitlines()[1:])[:200] + ")", None: ""}[ok]
    t.rec("M.ha.state", "PASS" if st == want else "FAIL", f"{n} is {st} (want {want}){note}")
    if n == "sa-a":
        end = time.time() + 45       # the shared-WAN pivot makes wan0 and takes the lease a few seconds after MASTER (as F/G's vip check, run 388; P run 420)
        while True:
            rc, out = L.sh("ip -4 -br addr show wan0")
            if "10.77.9.170" in out or time.time() >= end:
                break
            time.sleep(2)
        t.rec("M.sa.lease", "PASS" if "10.77.9.170" in out else "FAIL", f"sa-a holds the lease 10.77.9.170 on wan0: {out.strip()[:120]}")


def m_peers(ctx):
    t, n = ctx.t, ctx.node
    if n not in DUTS:
        return
    links = tunnels_of(n)
    for mine, _, _, _, _, _ in links:
        rc, key = L.sh(f"cat /etc/dmz/wg/{mine}/public.key")
        ctx.sy.put(f"pub-{n}-{mine}", key.strip())
    for mine, my_transit, peer_site, peer_tun, peer_transit, port in links:
        pub = ctx.sy.get(f"pub-{PRIMARY[peer_site]}-{peer_tun}", timeout=900)
        ep = f"{ENDPOINT_IP[peer_site]}:{port}"
        remote = f"{LAN[peer_site]}.0/24"
        if ctx.phase == V6_PHASE and peer_site in V6_SITES and SITE_OF_NODE[n] in V6_SITES:
            remote += "," + V6_SITES[peer_site]     # a dual-stack site peer (R-VPN-32): the peer site's routed /64 rides the same tunnel
        args = ["vpn", "site", "add", peer_site, "--tunnel", mine, "--pubkey", pub, "--endpoint", ep,
                "--remote", remote, "--ip", peer_transit]
        rc, out = ctx.dut.dmzctl(args)
        t.rec(f"M.peer.{mine}", "PASS" if rc == 0 else "FAIL", f"{n}: site {peer_site} on {mine} ({ep}, transit {peer_transit}): {out[-160:]}")


def m_clients(ctx):
    t, n = ctx.t, ctx.node
    if n not in CLIENT_LAN:
        return
    addr, gw = CLIENT_LAN[n]
    others = [f"{LAN[s]}.0/24" for s in LAN if s != SITE_OF_CLIENT[n]]
    # IPv6 on the LAN NIC (the rig's clients have it off until a test turns it on, as phase B does): router advertisements from the site's HA pair
    cmds = ["sysctl -qw net.ipv6.conf.ens19.disable_ipv6=0 net.ipv6.conf.ens19.accept_ra=2",
            f"ip addr flush dev ens19", f"ip addr add {addr}/24 dev ens19", "ip link set ens19 up"]
    cmds += [f"ip route replace {net} via {gw} dev ens19" for net in others]
    if n in PINHOLE_HOST:
        # the HE pinhole's host (::50 in the site's routed /64, the address the harness pings): the firewall's ICMP pinhole points at it
        cmds.append(f"ip -6 addr add {PINHOLE_HOST[n]}/64 dev ens19 2>/dev/null")
    for c in cmds:
        L.sh(c)
    rc, out = L.sh("ip -4 -br addr show ens19")
    t.rec("M.client.addr", "PASS" if addr in out else "FAIL", f"{n} ens19 is {addr}: {out.strip()[:100]}")


def m_lan(ctx):
    t, n = ctx.t, ctx.node
    if n not in PROBES:
        return
    for dst in PROBES[n]:
        ok = False
        end = time.time() + 45
        while time.time() < end and not ok:
            ok = L.ping_stats(dst, 3, wait=2)[1] == 3
            if not ok:
                time.sleep(5)
        t.rec(f"M.lan.{dst}", "PASS" if ok else "FAIL", f"{n} reaches the LAN address {dst} across the mesh (ICMP)")
        if not ok:
            # what the ping saw, in the job log (the diagnostic block below has the routes and the tunnels)
            print(f"::group::m-lan {n} -> {dst} ping\n{L.sh(f'ping -c3 -W2 {dst}', timeout=30)[1][-1200:]}\n"
                  f"{L.sh(f'ip -4 route get {dst}', timeout=15)[1][-400:]}\n::endgroup::", flush=True)


def m_ipv6(ctx):
    t, n = ctx.t, ctx.node
    if n not in V6:
        return
    end = time.time() + 120
    got = ""
    while time.time() < end:
        _, got = L.sh("ip -6 -br addr show dev ens19 scope global")
        if V6[n] in got:
            break
        time.sleep(5)
    t.rec(f"M.ipv6.{n}", "PASS" if V6[n] in got else "FAIL", f"{n} has a global address from {V6[n]}/64 (router advertisements): {got.strip()[:120]}")
    # run 1935 (phase P): the address can be left from an earlier phase, so the loop above ends at once; the default route comes with the next RA
    end2 = max(end, time.time() + 120)
    while True:
        _, routes = L.sh("ip -6 route show default dev ens19")
        if routes.strip() or time.time() >= end2:
            break
        time.sleep(5)
    if routes.strip():
        t.rec(f"M.ipv6.route.{n}", "PASS", f"{n} has an IPv6 default route via ens19: {routes.strip()[:120]}")
    else:
        t.rec(f"M.ipv6.route.{n}", "FAIL", f"observed: `ip -6 route show default dev ens19` printed nothing on {n}, so there is no IPv6 default route on ens19. "
              "The address check above only proves a global address; the default route comes from the router advertisement (RA) of the gateway, so no route means no usable RA arrived (router lifetime 0, RA not sent or filtered, or accept_ra off)")


def m_v6assign(ctx):
    """R-V6-13 on a real node: the LAN /64 is carved by `ipv6.assign: 0` from `wan.ipv6.tunnel.routed`; the applied config says so, the LAN .network file
    advertises exactly that /64 (the RA prefix, systemd-networkd [IPv6Prefix]) and the node holds an address in it. The clients' own addresses from it are M.ipv6."""
    t, n = ctx.t, ctx.node
    site = SITE_OF_NODE[n]
    routed = V6_SITES[site]
    ok, detail = judge_assign(ctx.dut.load(), routed)
    if ok is None:
        t.skip(f"M.v6assign.cfg.{n}", detail)
        return
    t.rec(f"M.v6assign.cfg.{n}", "PASS" if ok else "FAIL", f"{n}: {detail}")
    _, net = L.sh("cat /etc/systemd/network/10-dmz-lan.network")
    _, rad = L.sh("cat /etc/radvd.conf")
    ok_ra = judge_networkd_prefix(net, routed) or judge_radvd_prefix(rad, routed)     # every V6 node here is HA: radvd, not networkd, advertises
    t.rec(f"M.v6assign.ra.{n}", "PASS" if ok_ra else "FAIL",
          f"{n}: the LAN network file (or radvd.conf on an HA node) advertises {routed} (RA): " + " | ".join(ln.strip() for ln in (net + rad).splitlines() if "refix" in ln)[:160])
    pre = v6_pre(routed)
    _, addrs = L.sh("ip -6 -br addr show scope global")
    t.rec(f"M.v6assign.addr.{n}", "PASS" if f"{pre}::" in addrs else "FAIL", f"{n} holds an address inside {routed}: {addrs.strip()[:160]}")


def v6_firewall_addrs(site):
    """The firewall pair's addresses on the LAN /64: the gateway VIP ::1, the first node ::2 and the second ::3 (the values the failing runs showed)."""
    pre = v6_pre(V6_SITES[site])
    return [f"{pre}::{h}" for h in (1, 2, 3)]


def m_v6route_prep(ctx):
    """The static route's destination host: one address inside it on the client's lo, so an answer proves the route's next hop is the client."""
    n = ctx.node
    site = SITE_OF_CLIENT[n]
    rc, out = L.sh(f"ip -6 addr replace {M.V6_ROUTE_TARGET[site]}/128 dev lo")
    ctx.t.rec(f"M.v6route.host.{n}", "PASS" if rc == 0 else "FAIL", f"{n} answers for {M.V6_ROUTE_TARGET[site]} on lo: {out.strip()[:100]}")
    # run 677: the client's neighbour entries for the firewalls were FAILED from earlier and are not probed again while the firewall pings, so the answer
    # (sourced from the lo address) had no next hop. Start from an empty cache and resolve the firewall pair from the client's global address.
    print(f"::group::diag {n} (v6route prep): ip -6 neigh before\n{L.sh('ip -6 neigh', timeout=15)[1][-1500:]}\n::endgroup::", flush=True)
    L.sh("ip -6 neigh flush dev ens19", timeout=15)
    for dst in v6_firewall_addrs(site):
        L.sh(f"ping -6 -n -c2 -W1 -I ens19 {dst}", timeout=20)
    print(f"::group::diag {n} (v6route prep): ip -6 neigh after\n{L.sh('ip -6 neigh', timeout=15)[1][-1500:]}\n::endgroup::", flush=True)


def _v6_route_state(t, n, tid):
    site = SITE_OF_NODE[n]
    dest, target = M.V6_ROUTE_DEST[site], M.V6_ROUTE_TARGET[site]
    via = f"{v6_pre(V6_SITES[site])}::{M.V6_ROUTE_VIA_HOST}"
    _, out = L.sh(f"ip -6 route show {dest}")
    t.rec(f"M.v6route.{tid}.table.{n}", "PASS" if judge_route(out, dest, via) else "FAIL",
          f"{n}: `ip -6 route show {dest}` has the route via {via}: {out.strip()[:120]}")
    ok = False
    end = time.time() + 30
    while time.time() < end and not ok:
        ok = L.sh(f"ping -6 -n -c2 -W2 {target}", timeout=30)[0] == 0
        if not ok:
            time.sleep(3)
    t.rec(f"M.v6route.{tid}.ping.{n}", "PASS" if ok else "FAIL",
          f"{n} reaches {target} through the route (the answer comes back through the zone's anti-spoof set, R-RT-7)")
    if not ok:       # run 668: sa-a and sa-b failed here with nothing in the logs to explain it
        # run 671: all four nodes failed with route, neighbour and ruleset looking right; the packets on the wire and the counters of the anti-spoof and
        # input chains say where the request or the answer is lost
        print_diag(n, f"v6route {tid} ping failed", DIAG_V6_DUT + [
            "nft list chain inet dmz antispoof 2>&1 | grep -E 'counter packets'",
            "nft list chain inet dmz input 2>&1 | grep -n -E 'invalid|established|nd-neighbor|flood' | cut -c1-200",
            "nstat -az | grep -i -E 'icmp6|Ip6(InNoRoutes|InAddrErrors|OutNoRoutes|InDiscards)'",
            f"ip -6 route get {target}", "ip -6 addr show scope global", "ip -br link",
            f"timeout 8 tcpdump -nn -e -i ens19 -c 40 'icmp6 and (ip6[40]==128 or ip6[40]==129 or (ip6[40]>=133 and ip6[40]<=136))' 2>&1 & sleep 1; ping -6 -n -c2 -W2 {target}; wait"])


def m_v6route(ctx):
    """R-RT-5 on a real node: the IPv6 static route is in the routing table, traffic to its destination goes out through the next hop and the answer is
    accepted; then the role is applied again and the route is still there (a re-apply neither drops it nor changes anything)."""
    t, n = ctx.t, ctx.node
    _v6_route_state(t, n, "set")
    rc, out, _ = ctx.dut.ansible()
    t.rec(f"M.v6route.reapply.{n}", "PASS" if rc == 0 and "changed=0" in out else "FAIL", f"re-apply on {n}: rc={rc}, nothing changes: {out.strip()[-160:]!r}")
    _v6_route_state(t, n, "after")


def m_v6route_cli(ctx):
    """Evidence from the client while its site's firewall pings the route's destination (run 671: the ping failed on all four firewalls): the packets it
    sees on ens19, the address on lo, its routes and neighbours, its ICMPv6 counters. Printed, never a verdict."""
    n = ctx.node
    print(f"::group::diag {n} (v6route, client side, window start): ip -6 neigh\n{L.sh('ip -6 neigh', timeout=15)[1][-1500:]}\n::endgroup::", flush=True)
    for c in ["timeout 28 tcpdump -nn -e -i ens19 -c 60 'icmp6 and (ip6[40]==128 or ip6[40]==129 or (ip6[40]>=133 and ip6[40]<=136))' 2>&1",
              "sysctl net.ipv6.conf.ens19.accept_ra net.ipv6.conf.ens19.accept_dad net.ipv6.conf.ens19.forwarding net.ipv6.conf.all.disable_ipv6 2>&1",
              "ip -6 addr show dev lo; ip -6 route get 2001:470:b:659::1 2>&1 | head -3; ip -6 route; ip -6 neigh",
              "nstat -az | grep -i -E 'Icmp6(InEchos|OutEchoReps|InErrors|OutErrors|InNeighbor|OutNeighbor)|Ip6(InNoRoutes|InAddrErrors|InDiscards|OutNoRoutes)'"]:
        print(f"::group::diag {n} (v6route, client side): {c[:70]}\n{L.sh(c, timeout=40)[1][-2500:]}\n::endgroup::", flush=True)


def m_v6s2s_dut(ctx):
    """R-VPN-32 on a real node: the site tunnel toward the other IPv6 site has that site's routed /64 in its AllowedIPs, next to the IPv4 LAN."""
    t, n = ctx.t, ctx.node
    if ROLE_WANT.get(n) != "MASTER":
        # R-HA-9, Q-HA-6: a site peer is configured only while the node is MASTER, so a standby's tunnel lists no peer (run 664: empty AllowedIPs on hostb and sa-b)
        t.skip(f"M.v6s2s.allowed.{n}", f"{n} is the standby: its site peers are not configured while it is not MASTER (R-HA-9)")
        return
    v6t = [x[0] for x in tunnels_of(n) if x[2] in V6_SITES]
    for mine, _, peer_site, _, _, _ in tunnels_of(n):
        if peer_site not in V6_SITES:
            continue
        _, out = L.sh(f"ip netns exec remote wg show {mine} allowed-ips")
        want = V6_SITES[peer_site]
        t.rec(f"M.v6s2s.allowed.{n}.{mine}", "PASS" if judge_allowed_ips(out, want) else "FAIL",
              f"{n}: tunnel {mine} lists {want} (and {LAN[peer_site]}.0/24) in AllowedIPs: {out.strip()[:200]}")
    # the counters of the site tunnel around the clients' pings: the ping must have crossed it, not the HE tunnel (run 664 passed this check without it)
    before = {m: L.sh(f"ip netns exec remote wg show {m} transfer")[1] for m in v6t}
    ctx.sy.put(f"v6s2s-pre-{n}", "1")
    clients = [c for c, d in CLIENT_DUT.items()]
    for c in clients:
        ctx.sy.get(f"v6s2s-done-{c}", timeout=300)
    for m in v6t:
        after = L.sh(f"ip netns exec remote wg show {m} transfer")[1]
        ok = judge_transfer_grew(before[m], after, MIN_TUNNEL_BYTES)
        t.rec(f"M.v6s2s.carried.{n}.{m}", "PASS" if ok else "FAIL",
              f"{n}: tunnel {m} counters (rx, tx) {wg_transfer(before[m])} -> {wg_transfer(after)}: the IPv6 pings crossed the site tunnel (grew by >= {MIN_TUNNEL_BYTES} B each way)")
        if not ok:
            print_diag(n, f"v6s2s tunnel {m} did not carry the pings", DIAG_V6_DUT + DIAG_V6_NS)


def m_v6s2s_cli(ctx):
    """R-VPN-32 end to end: a client of one IPv6 site reaches the other site's client by its global address, across the WireGuard site tunnel, with
    a dual-stack peer (IPv6 rides the IPv4 underlay: the endpoints are IPv4)."""
    t, n = ctx.t, ctx.node
    other = [s for s in V6_SITES if s != SITE_OF_CLIENT[n]][0]
    dst = f"{v6_pre(V6_SITES[other])}::{M.V6_ROUTE_VIA_HOST}"
    for d in V6_MASTERS:            # the masters snapshot the site tunnels' counters first, so the pings are what moves them
        ctx.sy.get(f"v6s2s-pre-{d}", timeout=300)
    ok = False
    end = time.time() + 60
    while time.time() < end and not ok:
        ok = L.sh(f"ping -6 -n -c3 -W2 {dst}", timeout=30)[0] == 0
        if not ok:
            time.sleep(5)
    t.rec(f"M.v6s2s.ping.{n}", "PASS" if ok else "FAIL", f"{n} reaches {dst} (the other site's client) over IPv6 through the site tunnel")
    ctx.sy.put(f"v6s2s-done-{n}", "1" if ok else "0")
    if not ok:
        print_diag(n, "v6s2s ping failed", DIAG_V6_CLIENT)
        print(f"::group::m-v6s2s {n} -> {dst}\n{L.sh(f'ip -6 route get {dst}', timeout=15)[1][-400:]}\n"
              f"{L.sh(f'ping -6 -n -c3 -W2 {dst}', timeout=30)[1][-600:]}\n::endgroup::", flush=True)


def m_iso(ctx):
    """The sync link 10.254.0.0/30 (identical on both pairs, on purpose) is in no tunnel and no route: a client must not reach either sync address."""
    t, n = ctx.t, ctx.node
    if n not in CLIENT_LAN:
        return
    for dst in ("10.254.0.1", "10.254.0.2"):
        _, recv = L.ping_stats(dst, 2, wait=1)
        t.rec(f"M.iso.{n}.{dst}", "PASS" if recv == 0 else "FAIL", f"{n} cannot reach the sync address {dst} (not routed): {recv} replies")


DIAG_DUT = [
    "ip netns list; ip netns exec remote wg show all latest-handshakes; ip netns exec remote wg show all transfer; ip netns exec remote wg show all endpoints",
    "ip netns exec remote ip -4 route; ip netns exec remote ip -br addr",
    "ip -4 route; ip -br addr",
    "sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter",
    "nft list ruleset 2>&1 | grep -n -E '10\\.(50|200|100)\\.17|tunnel|s2s|forward' | head -60",
    "conntrack -L 2>/dev/null | grep -E 'icmp' | head -12",
]
DIAG_CLIENT = ["ip -4 route; ip -br addr", "ip -6 route show default; ip -br -6 addr show dev ens19"]


def m_diag(ctx):
    """Diagnostics, not checks: the routes, the tunnels' handshakes and counters, the forwarding rules that mention the LANs (no key material: wg
    shows the public keys and the handshake times only). Printed into the job log, grouped per node."""
    n = ctx.node
    cmds = DIAG_CLIENT if n in CLIENT_LAN else (DIAG_DUT if n in DUTS else [])
    for c in cmds:
        print(f"::group::diag {n}: {c[:60]}\n{L.sh(c, timeout=30)[1][-2500:]}\n::endgroup::", flush=True)


SCAN_PORTS = "1-1024,5201,8080,9000,9002"
FIREWALL_LAN = {"rig1": "10.50.17.1", "rig2": "10.200.17.1", "sa": "10.100.17.1"}
SCAN_TARGETS = {"cli1": ["10.200.17.21", "10.100.17.21"], "cli2": ["10.50.17.21", "10.100.17.21"], "sa-cli": ["10.50.17.21", "10.200.17.21"]}
FIREWALL_PROBE = {"cli1": "10.200.17.1", "cli2": "10.50.17.1", "sa-cli": "10.50.17.1"}   # a LAN address of a firewall that is not the client's own site
DROP_NODES = ["hosta", "hostb", "hostc", "sa-a", "sa-b"]


def m_scan(ctx):
    """A TCP port scan of the other two clients' LAN addresses, across the open mesh (nmap -sT, ports 1-1024 and the test services)."""
    t, n = ctx.t, ctx.node
    if n not in SCAN_TARGETS:
        return
    for dst in SCAN_TARGETS[n]:
        rc, out = L.sh(f"nmap -Pn -sT -p {SCAN_PORTS} -T4 --open {dst} 2>&1", timeout=600)
        opened = [ln.split()[0] for ln in out.splitlines() if "/tcp" in ln and " open " in ln]
        print(f"::group::scan {n} -> {dst}\n{out[-1500:]}\n::endgroup::", flush=True)
        t.rec(f"M.scan.{n}-{dst}", "PASS" if "Nmap done" in out else "FAIL",
              f"{n} scanned {dst} ({SCAN_PORTS}): open {opened or 'none'}")


def m_exc_probe(ctx):
    """The clients probe a firewall's LAN address, which its input chain does not open: the packets are dropped and logged (drop_log)."""
    t, n = ctx.t, ctx.node
    if n not in FIREWALL_PROBE:
        return
    dst = FIREWALL_PROBE[n]
    rc, out = L.sh(f"nmap -Pn -sT -p {SCAN_PORTS} -T4 {dst} 2>&1", timeout=600)
    t.rec(f"M.exc.probe.{n}", "PASS" if "Nmap done" in out else "FAIL", f"{n} probed the firewall's LAN address {dst}: {out.count('filtered')} ports filtered, {out.count('open')} lines with open")


def m_exc_count(ctx):
    """The firewalls count their logged drops: the kernel log's dmz-drop lines (rate limited) and the drop_log chain's counter."""
    t, n = ctx.t, ctx.node
    if n not in DROP_NODES:
        return
    _, lines = L.sh("journalctl -k --no-pager --since '-20 min' 2>/dev/null | grep -c 'dmz-drop' || true", timeout=60)
    _, ruleset = L.sh("nft -j list ruleset", timeout=60)
    dropped = 0
    try:
        for e in json.loads(ruleset).get("nftables", []):
            r = e.get("rule")
            if r and r.get("chain") == "drop_log":
                for x in r.get("expr", []):
                    if "counter" in x:
                        dropped += x["counter"].get("packets", 0)
                        break
    except ValueError:
        pass
    t.rec(f"M.exc.logged.{n}", "PASS", f"{n}: {lines.strip() or '0'} logged drops (kernel log, last 20 min), drop_log counter {dropped} packets")


def m_doctor(ctx):
    t, n = ctx.t, ctx.node
    if n not in DUTS:
        return
    rc, out = ctx.dut.doctor_settled()                    # the violent and manual failovers trip R-HA-30 by design (AL-HA-30); the doctor is judged on a settled pair
    why = ""
    try:
        doc = json.loads(out)
        code = doc.get("exit")
        bad = [f"{f.get('check')}: {str(f.get('text'))[:90]}" for f in (doc.get("findings") or []) if isinstance(f, dict) and f.get("level") == "defect"]
        why = "; " + " | ".join(bad[:4]) if bad else ""
    except ValueError:
        code = None
    t.rec(f"M.doctor.{n}", "PASS" if code in (0, 1) else "FAIL", f"dmzctl doctor on {n}: exit {code} (0 and 1 are fine, 2 is a defect){why}")
    if code not in (0, 1) and "wait-online" in why:
        # run 1902: wait-online had failed at the boot doctor reads, and the early boot never reaches Loki: the node's own journal says which link
        cp = subprocess.run("journalctl -b -o short-precise --no-pager -u systemd-networkd-wait-online -u systemd-networkd | head -120; networkctl list --no-pager; "
                            "cat /etc/systemd/system/systemd-networkd-wait-online.service.d/*.conf 2>&1",
                            shell=True, capture_output=True, text=True, timeout=60)
        print(f"--- {n}: this boot's networkd and wait-online:\n{cp.stdout}{cp.stderr}", flush=True)


def m_harness(ctx):
    t, n = ctx.t, ctx.node
    if n != "cliw":
        return
    body = json.dumps({"targets": list(PINHOLES.values()), "count": 5, "timeout": 2}).encode()
    seen = {}

    def probe():
        # run 188 (stage 6): the block ran while the pair was still settling after the violent failovers, 2 of 5 on both sites; poll, do not sample once
        try:
            req = urllib.request.Request(HARNESS + "/v1/ping", data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=120) as resp:
                seen["summary"] = json.loads(resp.read()).get("summary", {})
            seen.pop("err", None)
        except Exception as ex:                             # noqa: BLE001
            seen["err"] = ex
            return False
        return all(seen["summary"].get(a, {}).get("received", 0) >= 4 for a in PINHOLES.values())

    L.eventually(probe, within=120, every=10)
    if "err" in seen:
        t.rec("M.harness", "FAIL", f"the ICMP harness ({HARNESS}) did not answer from cliw: {seen['err']}")
        return
    summary = seen.get("summary", {})
    for site, addr in PINHOLES.items():
        s = summary.get(addr, {})
        recv = s.get("received", 0)
        t.rec(f"M.harness.{site}", "PASS" if recv >= 4 else "FAIL",
              f"the ICMP harness pings the {site} HE pinhole {addr}: received {recv} of {s.get('sent', 0)}")


V6_DUTS = ("hosta", "hostb", "sa-a", "sa-b")
V6_CLIENTS = ("cli1", "sa-cli")


def v6_blocks():
    """The IPv6 features of 1.40.44 on real nodes (phase M only): `ipv6.assign` carved from `tunnel.routed`, an IPv6 static route that survives an apply, and a
    dual-stack WireGuard site tunnel between rig-1 and rig-sa. They need the HE configs the mesh already applies; the values (he: off) are placeholders, but
    nothing here needs an uplink: the routed /64s are only advertised and routed between the sites."""
    return [Block("m-v6assign", {n: m_v6assign for n in V6_DUTS}, timeout=300),
            Block("m-v6route-prep", {n: m_v6route_prep for n in V6_CLIENTS}, timeout=120),
            Block("m-v6route", {**{n: m_v6route for n in V6_DUTS}, **{n: m_v6route_cli for n in V6_CLIENTS}}, timeout=1800),
            Block("m-v6s2s", {**{n: m_v6s2s_dut for n in V6_DUTS}, **{n: m_v6s2s_cli for n in V6_CLIENTS}}, timeout=420)]


def setup_blocks(v6=False):
    """Phase M's blocks. F, G, P and Q (suite_f.py, suite_perf.py) take the setup without the IPv6 blocks (v6=False): their configs and peers are unchanged."""
    out = [Block("m-isp", {"sa-isp": m_isp}, timeout=300),
           Block("m-apply", {n: m_apply for n in ("hosta", "hostb", "hostc", "sa-a", "sa-b")}, timeout=2400),
           Block("m-ha", {n: m_ha for n in ("hosta", "hostb", "sa-a", "sa-b")}, timeout=300),
           Block("m-peers", {n: m_peers for n in DUTS}, timeout=1200),
           Block("m-clients", {n: m_clients for n in ("cli1", "cli2", "sa-cli")}, timeout=300),
           Block("m-lan", {n: m_lan for n in ("cli1", "cli2", "sa-cli")}, timeout=900),
           Block("m-scan", {n: m_scan for n in SCAN_TARGETS}, timeout=1500),
           Block("m-exc-probe", {n: m_exc_probe for n in FIREWALL_PROBE}, timeout=900),
           Block("m-exc-count", {n: m_exc_count for n in DROP_NODES}, timeout=300),
           Block("m-diag", {n: m_diag for n in DUTS + list(CLIENT_LAN)}, timeout=180),
           Block("m-ipv6", {n: m_ipv6 for n in ("cli1", "sa-cli")}, timeout=300)]
    if v6:
        out += v6_blocks()
    return out + [Block("m-iso", {n: m_iso for n in ("cli1", "cli2", "sa-cli")}, timeout=120),
                  Block("m-doctor", {n: m_doctor for n in DUTS}, timeout=300),
                  Block("m-harness", {"cliw": m_harness}, timeout=300)]


IRTT_DIR = "/var/tmp/m-irtt"
IRTT_SECONDS = 60
IRTT_IP = {n: v[0] for n, v in CLIENT_LAN.items()}


def m_irtt_server(ctx):
    """irtt servers on the three clients: the steady-state probes below run between every pair of sites, through the site-to-site tunnels."""
    IB.start_server(ctx, f"M.irtt.server.{ctx.node}")


def m_irtt(profile):
    def run(ctx):
        """Every client probes both others with a fixed-rate two-way UDP stream (voice 20 ms/172 B, game 16 ms/96 B) for 60 s; loss, outage, rtt and jitter
        against the steady-state limits (irttflow.STEADY). The numbers are in every result's detail."""
        if not IB.have_irtt(ctx, f"M.irtt.{profile}.{ctx.node}"):
            return
        procs = IB.start_probes(ctx, list(CLIENT_LAN), IRTT_IP, IRTT_DIR, profile, IRTT_SECONDS)
        for p in procs:
            try:
                p.wait(timeout=IRTT_SECONDS + 60)
            except Exception:  # noqa: BLE001
                p.kill()
        IB.verify(ctx, f"M.irtt.{profile}", list(CLIENT_LAN), IRTT_IP, IRTT_DIR, profile, IF.STEADY[profile], 30)
    return run


def irtt_blocks():
    """The jitter and latency phase of the mesh: steady-state voice and game streams between all three sites."""
    c = ("cli1", "cli2", "sa-cli")
    return [Block("m-irtt-server", {n: m_irtt_server for n in c}, timeout=180),
            Block("m-irtt-voice", {n: m_irtt("voice") for n in c}, timeout=IRTT_SECONDS + 300),
            Block("m-irtt-game", {n: m_irtt("game") for n in c}, timeout=IRTT_SECONDS + 300)]


def blocks():
    b = setup_blocks(v6=True)
    return b[:-1] + irtt_blocks() + b[-1:]       # the harness block stays last


def cleanup(node, t):
    """After the phase: the DUTs roll back to the state before the first apply; sa-isp takes its fake ISP down."""
    if node in DUTS:
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    if node in CLIENT_LAN:
        IB.stop()
        L.sh("rm -rf " + IRTT_DIR, timeout=30)
    if node in V6_CLIENTS:
        L.sh(f"ip -6 addr del {M.V6_ROUTE_TARGET[SITE_OF_CLIENT[node]]}/128 dev lo")      # the static route's destination host (m-v6route-prep)
    if node == "sa-isp":
        L.sh(f"{sys.executable} {L.STATE}/bin/ispfix.py teardown", timeout=120)
        t.rec("M.isp.down", "PASS", "the fake ISP is removed")
        ok, detail = rigtime.teardown()
        t.rec("M.isp.time-down", "PASS" if ok else "FAIL", detail)
    return t.done()
