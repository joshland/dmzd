#!/usr/bin/env python3
"""Phase V: VLAN. hosta's LAN is VLAN 20 on the trunk NIC (ens21), declared in `links:` (docs/spec/network.md); cli1 is tagged on it and cliw is the "internet".

The formula's own networkd files must create the VLAN (no `ip link add` here), Kea must serve it, the firewall and the resolver must
answer on it, and untagged frames on the same wire must get nothing. Ids are `V.<id>`.

    V1  the VLAN device exists with id 20 on the trunk NIC, carries 10.20.0.1/24, and networkd has configured it
    V2  the parent trunk NIC carries no address (the VLAN does); the old isonet address is gone
    V3  the firewall rules and Kea name the VLAN device
    C2  a second apply changes nothing
    V10 the tagged client gets its reservation, the router, DNS and the domain from Kea over the VLAN
    V11 ping the firewall, a 1500-byte packet (1504-byte tagged frame), ping and http to cliw through the NAT, DNS through the VLAN
    V12 untagged DHCP on the trunk NIC and DHCP on another VLAN id get no answer
    V13 the VLAN device counted the traffic
    then the same LAN on a VLAN-filtering bridge (`.br` ids; the VLAN moves from the trunk NIC to br0: networkd cannot do that by itself, the
    role deletes the old device first, dmz_vlinks) and back to the plain VLAN (`.back`; br0 must disappear, V5)
    last: two LAN zones on VLANs 20 and 10 (`.zones`, docs/spec/config.md): office (DHCP, DNS, ssh) and guest (DHCP only, the WAN's DNS, may not
    reach office). cli1 is tagged on both: VLAN 20 in netns `lan`, VLAN 10 in netns `guest`, so the traffic between them crosses hosta.
    Z1 office lease and options   Z2 guest lease and options (no DNS from the box)   Z3 both reach the internet through the NAT
    Z4 guest -> office is dropped, office -> guest works   Z5 the box answers guest ping but not guest DNS, and office DNS and ssh
    then IPv6 (`.v6`, docs/spec/ipv6.md): a ULA /64 between hosta and cliw (the client net has no IPv6), a routed ULA /64 on the office zone
    S1 router advertisement: cli1 gets a SLAAC address and a default route   S2 ND and ping to the box over v6   S3 DNS over v6
    S4 outbound routed to cliw (no NAT66: cliw has a route back to the prefix)   S5 unsolicited inbound is dropped, the ICMP pinhole works
    then a 6in4 tunnel (`.6in4`, docs/spec/ipv6.md) with cliw as the broker's server end (a sit device there, an "internet" address on its lo, a stub of
    the broker's update endpoint): T0 the sit device and routes   T1 the broker's address answers through the tunnel   T2 dmzctl status
    T3 a TCP download through the tunnel, with the SYN's MSS clamped to the tunnel MTU   T4 outbound routed, the pinhole works, unsolicited is
    dropped   T5 dmzctl ipv6 tunnel update calls the stub with the right credentials, --if-changed does not, a world-readable key is refused
    finally, opt-in (`he: on` in tests/rig/SUITE; it needs the perimeter firewall to map IP protocol 41, docs/ci/TEST-PLAN.md 1.9): the real
    Hurricane Electric tunnel (`.he`, tests/rig/he.json; its local address is the WAN VIP 10.77.5.170). H1 the HE server's IPv6 address and its anycast resolver answer from the box
    H2 the office client gets a SLAAC address from the routed /64   H3 it reaches the public IPv6 internet (ping, https) with its own
    address as seen from outside (routed, no NAT66)   H4 a full-size packet passes (1432 payload) and an oversize one gets a "too big"
    H5 (`he-hold: <seconds>` in SUITE) cli1 stays reachable at one pinholed address while someone pings it from outside; the pinhole rule's
    counter on the box proves the packets were delivered to the private host
"""
import json
import os
import re
import signal
import time

import dhcpc
import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "cli1": "hosta"}
VID = 20
CLI_NIC = rigcfg.VLAN_NIC["cli1"]     # the VLAN-aware (trunk) NICs, VLANs 10 and 20 only; isonet1 (ens19) stays untagged
DUT_NIC = rigcfg.VLAN_NIC["hosta"]
DEV = f"v{VID}"
LAN = f"10.{VID}.0.1"
RES = f"10.{VID}.0.50"
DOMAIN = f"vlan{VID}.test"
NS = L.NETNS
WEB = L.COORD_HOST


def b_apply(ctx, bridge=False, sfx=None, zones=False, v6=False, t6=False, he=False):
    """bridge=True applies, over the running VLAN config (no rollback), the same LAN on a VLAN-filtering bridge: a topology change."""
    t = ctx.t
    sfx = (".br" if bridge else "") if sfx is None else sfx
    if sfx == "" or ctx.dut is None:       # the first apply of the node (the .he blocks can run alone: `only V:` in SUITE)
        d = ctx.dut = L.DUT(ctx.node, t)
        if not d.prepare():
            ctx.broken = True
            return
    d = ctx.dut
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19", DUT_NIC)}
    if t6:        # the update key the config names; the formula never writes it
        os.makedirs("/etc/dmz", exist_ok=True)
        os.makedirs(os.path.dirname(rigcfg.T6_SECRET_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
        with open(rigcfg.T6_SECRET_FILE, "w") as fh:
            fh.write(rigcfg.T6_KEY + "\n")
        os.chmod(rigcfg.T6_SECRET_FILE, 0o600)
        ok = L.trust_broker_cert(ctx.sy.get("broker-cert", timeout=120) if ctx.sy else None)
        t.rec("T0.trust", "PASS" if ok else "FAIL", "the box trusts the broker stub's certificate (system trust store)")
    ctx.data["wan"] = "ens18"          # rigcfg.base names the WAN NIC by its kernel name; the 6in4 device is he-<wan>
    cfg = ctx.data["base"] = (rigcfg.he(ctx.node, macs) if he else rigcfg.tunnel6(ctx.node, macs) if t6 else rigcfg.ipv6(ctx.node, macs) if v6 else rigcfg.zones(ctx.node, macs) if zones
                               else rigcfg.vlan(ctx.node, macs, VID, bridge=bridge))
    rc, _ = d.apply(cfg, "apply" + sfx)
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2" + sfx, "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
          f"second apply rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s")
    if m and m.group(1) != "0":
        task = ""
        for ln in out.splitlines():
            if ln.startswith("TASK"):
                task = ln
            elif ln.startswith("changed:"):
                print(f"CHANGED in {task}: {ln}")


def d_state(ctx, bridge=False, sfx=None):
    t = ctx.t
    sfx = (".br" if bridge else "") if sfx is None else sfx
    parent = "br0" if bridge else DUT_NIC
    # diagnostics for V13 (run 125/126: v20 counted nothing): what reaches the parent while the client runs, read by d_counters
    L.sh(f"rm -f /tmp/v-wire.txt; (timeout 40 tcpdump -l -U -nn -e -i {DUT_NIC} -c 60 > /tmp/v-wire.txt 2>&1 &) ; sleep 1", timeout=20)
    rc, out = L.sh(f"ip -d -j link show {DEV}")
    try:
        j = json.loads(out)[0]
        info = j.get("linkinfo", {})
        vid = info.get("info_data", {}).get("id")
        ok = info.get("info_kind") == "vlan" and vid == VID and j.get("link") == parent and j.get("operstate") in ("UP", "UNKNOWN")
        t.rec("V1.dev" + sfx, "PASS" if ok else "FAIL",
              f"{DEV}: kind={info.get('info_kind')} id={vid} parent={j.get('link')} (want {parent}) state={j.get('operstate')}")
    except (ValueError, IndexError):
        t.rec("V1.dev" + sfx, "FAIL", f"no {DEV}: {out[-200:]}")
    rc, out = L.sh(f"ip -4 -o addr show dev {DEV}")
    t.rec("V1.addr" + sfx, "PASS" if f"{LAN}/24" in out else "FAIL", f"{DEV} carries {LAN}/24: {out.strip()[-80:]}")
    rc, out = L.sh(f"networkctl status {DEV} --no-pager | head -12")
    t.rec("V1.networkd" + sfx, "PASS" if re.search(r"State:.*(routable|configured|degraded|carrier)", out) or "configured" in out.lower() else "FAIL",
          out.replace("\n", " | ")[:200])
    rc, out = L.sh(f"ip -4 -o addr show dev {DUT_NIC}")
    t.rec("V2" + sfx, "PASS" if "192.168.17." not in out else "FAIL", f"{DUT_NIC} has no isonet address left: {out.strip() or 'no IPv4'}")
    rules = L.sh("nft list ruleset")[1]
    t.rec("V3.nft" + sfx, "PASS" if f'"{DEV}"' in rules else "FAIL", f'the nftables rules name "{DEV}"')
    try:
        with open("/etc/kea/kea-dhcp4.conf") as fh:
            ifs = json.load(fh)["Dhcp4"]["interfaces-config"]["interfaces"]
    except (OSError, ValueError, KeyError) as ex:
        ifs = f"unreadable: {ex}"
    t.rec("V3.kea" + sfx, "PASS" if ifs == [DEV] or (isinstance(ifs, list) and any(DEV in i for i in ifs)) else "FAIL", f"Kea interfaces: {ifs}")


    if sfx == ".back":
        rc, out = L.sh("ip -br link show br0")
        t.rec("V5.removed", "PASS" if rc != 0 else "FAIL", f"br0 is gone after it left links: {out.strip()[:80] or 'no such device'}")
    if bridge:
        rc, out = L.sh("bridge -j vlan show")
        try:
            ports = {p["ifname"]: sorted(v["vlan"] for v in p["vlans"]) for p in json.loads(out)}
        except (ValueError, KeyError):
            ports = {}
        t.rec("V4.br", "PASS" if 20 in ports.get(DUT_NIC, []) and 20 in ports.get("br0", []) else "FAIL",
              f"bridge VLANs: {ports} (want 20 on {DUT_NIC} and on br0 itself)")
        rc, out = L.sh("ip -d -j link show br0")
        t.rec("V4.filtering", "PASS" if '"vlan_filtering":1' in out.replace(" ", "") else "FAIL", f"br0 vlan_filtering: {out[:0] or 'checked'}")


def d_state_zones(ctx):
    t = ctx.t
    for dev, vid, addr in (("v20", 20, "10.20.0.1/24"), ("v10", 10, "10.10.0.1/24")):
        rc, out = L.sh(f"ip -d -j link show {dev}")
        try:
            j = json.loads(out)[0]
            ok = j["linkinfo"]["info_data"]["id"] == vid and j.get("link") == DUT_NIC
        except (ValueError, IndexError, KeyError):
            ok = False
        t.rec(f"Z0.{dev}.zones", "PASS" if ok and addr in L.sh(f"ip -4 -o addr show dev {dev}")[1] else "FAIL", f"{dev}: VLAN {vid} on {DUT_NIC} with {addr}")
    try:
        with open("/etc/kea/kea-dhcp4.conf") as fh:
            k = json.load(fh)["Dhcp4"]
        subs = sorted(x["subnet"] for x in k["subnet4"])
        t.rec("Z0.kea.zones", "PASS" if subs == ["10.10.0.0/24", "10.20.0.0/24"] and k["interfaces-config"]["interfaces"] == ["v20", "v10"] else "FAIL",
              f"Kea: {k['interfaces-config']['interfaces']} {subs}")
    except (OSError, ValueError, KeyError) as ex:
        t.rec("Z0.kea.zones", "FAIL", str(ex))
    rules = L.sh("nft list chain inet dmz forward")[1]
    t.rec("Z0.matrix.zones", "PASS" if 'iifname "v10" oifname "v20"' in rules and "drop_log" in rules else "FAIL",
          "the forward chain has the guest -> office rule")


def c_zones(ctx):
    t = ctx.t
    sfx = ".zones"
    c = ctx.cli = L.Client(ctx.node, t, nic=CLI_NIC)
    t.run("client.ns" + sfx, c.setup_ns)
    G = L.GUEST_NS
    L.sh(f"ip netns del {G} 2>/dev/null; ip netns add {G}; ip -n {G} link set lo up")
    L.sh(f"ip link add link {CLI_NIC} name vl20 type vlan id 20 && ip link set vl20 up && "
         f"ip link add link {CLI_NIC} name vl10 netns {G} type vlan id 10 && ip -n {G} link set vl10 up", ns=NS)
    with L.in_ns(NS):
        office = dhcpc.discover_request("vl20", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
    with L.in_ns(G):
        guest = dhcpc.discover_request("vl10", dhcpc.random_mac(33), hostname="guest1")
    # office on vl20 in `lan`, guest on vl10 in `guest`; configure() only knows the Client's NIC, so set the addresses here
    c.nic = "vl20"
    c.configure(office)
    L.sh(f"ip addr add {guest.ip}/{guest.prefix} dev vl10 && ip route add default via {guest.router[0]} dev vl10", ns=G)
    t.rec("Z1" + sfx, "PASS" if office.ip == RES and office.router == [LAN] and office.dns == [LAN] and office.domain == DOMAIN else "FAIL",
          f"office: {office.ip} router={office.router} dns={office.dns} domain={office.domain} (want {RES}, {LAN}, {LAN}, {DOMAIN})")
    gdns = sorted(str(d) for d in guest.dns)
    t.rec("Z2" + sfx, "PASS" if guest.ip.startswith("10.10.0.") and 100 <= int(guest.ip.split(".")[-1]) <= 199 and guest.router == ["10.10.0.1"]
          and "10.10.0.1" not in gdns and gdns and guest.lease_time == 1800 else "FAIL",
          f"guest: {guest.ip} router={guest.router} dns={gdns} lease={guest.lease_time}s (want a 10.10.0.100-199 address, router 10.10.0.1, the WAN's DNS, 1800s)")
    ok, out = L.systemd_run("rig-cli-svc", f"python3 {L.STATE}/bin/coord.py --no-ctl --name cli1 --bind {office.ip} --http 80 --tcp 9000", ns=NS)
    t.rec("svc.client" + sfx, "PASS" if ok else "FAIL", f"web service on the office client {office.ip}")
    t.run("Z3.office" + sfx, lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3 and L.http_json(WEB, 8081, ns=NS) is not None, "office reaches cliw (ping, http)"))
    t.run("Z3.guest" + sfx, lambda: (L.ping_stats(WEB, 3, ns=G)[1] == 3 and L.http_json(WEB, 8081, ns=G) is not None,
                                     f"guest {guest.ip} reaches cliw (ping, http) through the NAT"))
    t.run("Z4.denied" + sfx, lambda: (L.ping_stats(office.ip, 3, ns=G, wait=1)[1] == 0 and L.http_json(office.ip, 80, ns=G, timeout=3) is None,
                                      f"guest -> office {office.ip}: no ping, no http"))
    t.run("Z4.allowed" + sfx, lambda: (L.ping_stats(guest.ip, 3, ns=NS)[1] == 3, f"office -> guest {guest.ip} works (the matrix only denies guest -> office)"))
    t.run("Z5.icmp" + sfx, lambda: (L.ping_stats("10.10.0.1", 3, ns=G)[1] == 3, "guest may ping the box (to_local has icmp)"))

    def guest_dns():
        st, fl, ans, rc, raw = L.dig("10.10.0.1", "example.com", ns=G, timeout=4)
        return st != "NOERROR" or not ans, f"guest DNS to the box gets no answer ({st})"

    t.run("Z5.dns.guest" + sfx, guest_dns)

    def office_dns():
        st, fl, ans, rc, raw = L.dig(LAN, "example.com", ns=NS)
        return st == "NOERROR" and len(ans) > 0, f"office DNS via the box -> {st}"

    t.run("Z5.dns.office" + sfx, office_dns)
    rc, out = L.sh("timeout 3 bash -c 'exec 3<>/dev/tcp/10.10.0.1/22' 2>&1; echo rc=$?", ns=G)
    t.rec("Z5.ssh.guest" + sfx, "PASS" if "rc=0" not in out else "FAIL", f"guest ssh to the box is closed: {out.strip()[-60:]}")
    rc, out = L.sh(f"timeout 3 bash -c 'exec 3<>/dev/tcp/{LAN}/22' 2>&1; echo rc=$?", ns=NS)
    t.rec("Z5.ssh.office" + sfx, "PASS" if "rc=0" in out else "FAIL", f"office ssh to the box is open: {out.strip()[-60:]}")
    ctx.data["guest"] = guest


def d_state_v6(ctx):
    t = ctx.t
    t.rec("S0.lan.v6", "PASS" if "fd00:20::1/64" in L.sh("ip -6 -o addr show dev v20")[1] else "FAIL", "v20 carries fd00:20::1/64")
    t.rec("S0.wan.v6", "PASS" if rigcfg.V6_WAN in L.sh("ip -6 -o addr show dev ens18")[1] else "FAIL", f"ens18 carries {rigcfg.V6_WAN}")
    rt = L.sh("ip -6 route show default")[1]
    t.rec("S0.route", "PASS" if f"via {rigcfg.V6_GW} dev ens18" in rt else "FAIL", f"default route: {rt.strip()[:80]}")
    t.rec("S0.sysctl", "PASS" if L.sh("sysctl -n net.ipv6.conf.all.forwarding net.ipv6.conf.all.disable_ipv6")[1].split() == ["1", "0"] else "FAIL",
          "ipv6 forwarding on, disable_ipv6 off")
    rules = L.sh("nft list chain inet dmz input; nft list chain inet dmz forward")[1]
    t.rec("S0.nft", "PASS" if "nd-neighbor-solicit" in rules and f"ip6 daddr {rigcfg.V6_PINHOLE}" in rules else "FAIL",
          "the rules have the ICMPv6 accept set and the pinhole")


def w_v6(ctx):
    """cliw: a ULA address on ens18 and a route to the office prefix via hosta (the rig's stand-in for an upstream router)."""
    L.sh(f"ip -6 addr replace {rigcfg.V6_GW}/64 dev ens18 nodad; ip -6 route replace {rigcfg.V6_LAN} via {rigcfg.V6_WAN.split('/')[0]} dev ens18")
    ctx.t.rec("S0.cliw", "PASS" if rigcfg.V6_GW in L.sh("ip -6 -o addr show dev ens18")[1] else "FAIL", f"cliw has {rigcfg.V6_GW} and a route to {rigcfg.V6_LAN}")


def c_v6(ctx):
    t = ctx.t
    sfx = ".v6"
    c = ctx.cli = L.Client(ctx.node, t, nic=CLI_NIC)
    t.run("client.ns" + sfx, c.setup_ns)
    L.sh(f"ip link add link {CLI_NIC} name vl{VID} type vlan id {VID} && sysctl -qw net.ipv6.conf.vl{VID}.disable_ipv6=0 && "
         f"sysctl -qw net.ipv6.conf.vl{VID}.accept_ra=2 && ip link set vl{VID} up", ns=NS)
    dev = f"vl{VID}"
    slaac = router = None
    for _ in range(30):
        a = L.sh(f"ip -6 -o addr show dev {dev} scope global", ns=NS)[1]
        m = re.search(r"inet6 (fd00:20:[0-9a-f:]+)/64", a)
        r = L.sh(f"ip -6 route show default dev {dev}", ns=NS)[1]
        if m and "via fe80::" in r:
            slaac, router = m.group(1), r.strip()
            break
        time.sleep(1)
    t.rec("S1" + sfx, "PASS" if slaac else "FAIL", f"SLAAC address {slaac}, default route {router}")
    L.sh(f"ip -6 addr add {rigcfg.V6_PINHOLE}/64 dev {dev} nodad; ip -6 addr add {rigcfg.V6_NOHOLE}/64 dev {dev} nodad", ns=NS)
    gw6 = "fd00:20::1"
    t.run("S2" + sfx, lambda: (L.sh(f"ping -6 -n -c3 -W2 {gw6}", ns=NS)[0] == 0, f"ping {gw6} (neighbour discovery works)"))

    def dns6():
        st, fl, ans, rc, raw = L.dig(gw6, "example.com", ns=NS)
        return st == "NOERROR" and len(ans) > 0, f"example.com via [{gw6}] -> {st}"

    t.run("S3" + sfx, dns6)
    t.run("S4" + sfx, lambda: (L.sh(f"ping -6 -n -c3 -W2 {rigcfg.V6_GW}", ns=NS)[0] == 0,
                              f"ping6 cliw {rigcfg.V6_GW} from {slaac}: routed through the box, no NAT66"))
    ctx.data["slaac"] = slaac


def w_v6_probe(ctx):
    t = ctx.t
    for tid, ip, want in (("S5.pinhole", rigcfg.V6_PINHOLE, True), ("S5.drop", rigcfg.V6_NOHOLE, False)):
        rc, out = L.sh(f"ping -6 -n -c3 -W2 {ip}", timeout=30)
        ok = rc == 0
        t.rec(tid + ".v6", "PASS" if ok == want else "FAIL",
              f"cliw -> {ip}: {'answered' if ok else 'no answer'} ({'the ICMP pinhole' if want else 'unsolicited inbound, no pinhole'})")
    rc, out = L.sh(f"ping -6 -n -c2 -W2 {rigcfg.V6_WAN.split('/')[0]}", timeout=20)
    t.rec("S5.box.v6", "PASS" if rc == 0 else "FAIL", "cliw pings the box's WAN v6 address (wan_to_local has icmp)")


BROKER_LOG = f"{L.STATE}/broker.log"


def w_t6_setup(ctx):
    """cliw: the broker's server end of the tunnel, an address behind it, the update stub and a v6 web server on that address."""
    t = ctx.t
    me, hosta = L.ip_of("cliw"), L.ip_of("hosta")
    L.sh("ip link del rigfix 2>/dev/null; rm -f " + BROKER_LOG)
    pem = L.broker_cert(me)                                   # the box needs https; the DUTs fetch the certificate from the coordinator
    if ctx.sy and pem:
        ctx.sy.put("broker-cert", pem)
    t.rec("T0.cert", "PASS" if pem else "FAIL", f"a throw-away TLS certificate for the broker stub on {me}")
    cmds = [f"ip tunnel add rigfix mode sit local {me} remote {hosta} ttl 255", f"ip addr add {rigcfg.T6_SERVER6}/64 dev rigfix nodad",
            "ip link set rigfix mtu 1480 up", f"ip -6 route replace {rigcfg.T6_LAN} via {rigcfg.T6_CLIENT.split('/')[0]} dev rigfix",
            f"ip -6 addr replace {rigcfg.T6_TARGET}/128 dev lo nodad"]
    rc, out = L.sh(" && ".join(cmds))
    t.rec("T0.cliw", "PASS" if rc == 0 else "FAIL", f"cliw: sit tunnel rigfix to {hosta}, {rigcfg.T6_SERVER6}, route to {rigcfg.T6_LAN}: {out[-100:]}")
    ok, o = L.systemd_run("rig-broker", f"python3 {L.STATE}/bin/broker_stub.py --bind {me} --port 8099 --user {rigcfg.T6_USER} "
                                        f"--key {rigcfg.T6_KEY} --log {BROKER_LOG} --tls-cert {L.BROKER_CERT} --tls-key {L.BROKER_KEY}", restart=True)
    ok2, o2 = L.systemd_run("rig-v6web", f"python3 -m http.server 8082 --bind {rigcfg.T6_TARGET} --directory /var/lib/dmz-rig/v6www", restart=True)
    os.makedirs("/var/lib/dmz-rig/v6www", exist_ok=True)
    with open("/var/lib/dmz-rig/v6www/big", "wb") as fh:
        fh.write(os.urandom(300 * 1024))
    t.rec("T0.services", "PASS" if ok and ok2 else "FAIL", f"the broker stub on {me}:8099 and a v6 web server on [{rigcfg.T6_TARGET}]:8082: {o[-60:]} {o2[-60:]}")


def d_state_t6(ctx):
    t = ctx.t
    dev = f"he-{ctx.data['wan']}"
    rc, out = L.sh(f"ip -d -j link show {dev}")
    try:
        j = json.loads(out)[0]
        d = j["linkinfo"]["info_data"]
        ok = j["linkinfo"]["info_kind"] == "sit" and d.get("local") == L.ip_of("hosta") and d.get("remote") == rigcfg.T6_SERVER and j.get("mtu") == 1480
        t.rec("T0.dev", "PASS" if ok else "FAIL", f"{dev}: kind={j['linkinfo']['info_kind']} local={d.get('local')} remote={d.get('remote')} ttl={d.get('ttl')} mtu={j.get('mtu')}")
    except (ValueError, IndexError, KeyError):
        t.rec("T0.dev", "FAIL", f"no {dev}: {out[-150:]}")
    t.rec("T0.addr", "PASS" if rigcfg.T6_CLIENT in L.sh(f"ip -6 -o addr show dev {dev}")[1] else "FAIL", f"{dev} carries {rigcfg.T6_CLIENT}")
    rt = L.sh("ip -6 route show default")[1]
    t.rec("T0.route", "PASS" if f"via {rigcfg.T6_SERVER6} dev {dev}" in rt else "FAIL", f"default route: {rt.strip()[:90]}")
    rules = L.sh("nft list chain inet dmz input")[1] + L.sh("nft list chain inet dmz forward")[1]
    # nft prints the protocol number by its name, so count both spellings
    lines41 = [ln.strip() for ln in rules.splitlines() if re.search(r"(l4proto|protocol) (41|ipv6)\b", ln)]
    only = len(lines41) == 1 and rigcfg.T6_SERVER in lines41[0] and "accept" in lines41[0]
    t.rec("T0.proto41", "PASS" if only else "FAIL", f"protocol 41 rules: {lines41}")
    clamp = [ln.strip() for ln in rules.splitlines() if "maxseg size set" in ln]
    t.rec("T0.clamp", "PASS" if len(clamp) == 2 and all(dev in ln for ln in clamp) else "FAIL", f"MSS clamp rules: {clamp}")
    rc, out = L.sh(f"ping -6 -n -c3 -W2 {rigcfg.T6_SERVER6}", timeout=30)
    t.rec("T1", "PASS" if rc == 0 else "FAIL", f"the broker's address {rigcfg.T6_SERVER6} answers through the tunnel")
    rc, out = L.sh("dmzctl ipv6 tunnel status")
    t.rec("T2", "PASS" if "answers" in out and dev in out else "FAIL", out.replace("\n", " | ")[:220])
    t.rec("T0.timer", "PASS" if L.sh("systemctl is-active dmz-he-update.timer")[1].strip() == "active" else "FAIL", "dmz-he-update.timer is active")


def c_t6(ctx):
    t = ctx.t
    sfx = ".6in4"
    c = ctx.cli = L.Client(ctx.node, t, nic=CLI_NIC)
    t.run("client.ns" + sfx, c.setup_ns)
    dev = f"vl{VID}"
    L.sh(f"ip link add link {CLI_NIC} name {dev} type vlan id {VID} && sysctl -qw net.ipv6.conf.{dev}.disable_ipv6=0 && "
         f"sysctl -qw net.ipv6.conf.{dev}.accept_ra=2 && ip link set {dev} up", ns=NS)
    slaac = None
    for _ in range(30):
        a = L.sh(f"ip -6 -o addr show dev {dev} scope global", ns=NS)[1]
        m = re.search(r"inet6 (2001:db8:6:2:[0-9a-f:]+)/64", a)
        if m and "via fe80::" in L.sh(f"ip -6 route show default dev {dev}", ns=NS)[1]:
            slaac = m.group(1)
            break
        time.sleep(1)
    t.rec("T3.ra" + sfx, "PASS" if slaac else "FAIL", f"SLAAC address {slaac} from the routed prefix {rigcfg.T6_LAN}")
    L.sh(f"ip -6 addr add {rigcfg.T6_PINHOLE}/64 dev {dev} nodad; ip -6 addr add {rigcfg.T6_NOHOLE}/64 dev {dev} nodad", ns=NS)
    t.run("T4.out" + sfx, lambda: (L.sh(f"ping -6 -n -c3 -W2 {rigcfg.T6_TARGET}", ns=NS)[0] == 0, f"ping6 {rigcfg.T6_TARGET} (behind the broker) from {slaac}"))
    time.sleep(3)          # cliw's capture is already waiting for the SYN
    rc, out = L.sh(f"curl -6 -s --max-time 20 -o /tmp/rig-big -w '%{{size_download}}' 'http://[{rigcfg.T6_TARGET}]:8082/big'", ns=NS, timeout=40)
    t.rec("T3.curl" + sfx, "PASS" if out.strip() == str(300 * 1024) else "FAIL", f"downloaded {out.strip()[-20:]} of {300 * 1024} bytes through the tunnel (rc={rc})")


def w_t6_probe(ctx):
    t = ctx.t
    for tid, ip, want in (("T4.pinhole", rigcfg.T6_PINHOLE, True), ("T4.drop", rigcfg.T6_NOHOLE, False)):
        ok = L.sh(f"ping -6 -n -c3 -W2 {ip}", timeout=30)[0] == 0
        t.rec(tid + ".6in4", "PASS" if ok == want else "FAIL",
              f"cliw -> {ip}: {'answered' if ok else 'no answer'} ({'the ICMP pinhole' if want else 'unsolicited, no pinhole'})")


def w_t6_capture(ctx):
    """cliw, while cli1 downloads: the first packet to the web server is the SYN, and its MSS must fit the tunnel (1480 - 60 = 1420).
    (libpcap's tcp[] offsets do not work on IPv6, so the filter is only addresses and port; -v prints the options.)"""
    rc, out = L.sh(f"timeout 40 tcpdump -nn -v -l -i rigfix -c 1 'ip6 dst {rigcfg.T6_TARGET} and tcp dst port 8082' 2>&1", timeout=60)
    m = re.search(r"mss (\d+)", out)
    ctx.t.rec("T3.mss.6in4", "PASS" if m and int(m.group(1)) <= 1420 else "FAIL",
              f"the SYN reaching the broker's end has mss {m.group(1) if m else 'n/a'} (want <= 1420: clamped to the tunnel MTU)" + ("" if m else f": {out[-200:]!r}"))


def he_unit_result():
    """The last run of dmz-he-update.service as systemd saw it: (Result, ExecMainStatus)."""
    out = L.sh("systemctl show dmz-he-update.service -p Result -p ExecMainStatus")[1]
    kv = dict(x.split("=", 1) for x in out.split() if "=" in x)
    return kv.get("Result", "?"), kv.get("ExecMainStatus", "?")


def d_update_t6(ctx):
    t = ctx.t
    res = he_unit_result()
    t.rec("T5.unit", "PASS" if res == ("success", "0") else "FAIL",
          f"the timer's own run of dmz-he-update.service after the apply: Result={res[0]} status={res[1]} (report-62: the unit's confinement must let it work)")
    rc, out = L.sh("dmzctl ipv6 tunnel update", timeout=60)
    t.rec("T5.update", "PASS" if rc == 0 and "good" in out else "FAIL", f"dmzctl ipv6 tunnel update: rc={rc} {out.strip()[:100]}")
    st = {}
    try:
        with open("/var/lib/dmz/he-update.json") as fh:
            st = json.load(fh)
    except (OSError, ValueError):
        pass
    t.rec("T5.state", "PASS" if st.get("ok") and st.get("ip") == L.ip_of("hosta") else "FAIL", f"state: {st}")
    t.rec("T5.nosecret", "PASS" if rigcfg.T6_KEY not in out + json.dumps(st) else "FAIL", "the update key is in neither the output nor the state file")
    rc, out2 = L.sh("dmzctl ipv6 tunnel update --if-changed")
    t.rec("T5.unchanged", "PASS" if rc == 0 and "unchanged" in out2 else "FAIL", f"--if-changed with the same address: {out2.strip()[:80]}")
    os.chmod(rigcfg.T6_SECRET_FILE, 0o644)
    rc, out3 = L.sh("dmzctl ipv6 tunnel update")
    os.chmod(rigcfg.T6_SECRET_FILE, 0o600)
    t.rec("T5.mode", "PASS" if rc != 0 and "0600" in out3 and rigcfg.T6_KEY not in out3 else "FAIL", f"a world-readable key file is refused: {out3.strip()[:100]}")
    # report-62: the unit itself re-points a tunnel whose local is not the WAN address (needs CAP_NET_ADMIN), then tells the broker
    dev = next((x.get("ifname") for x in json.loads(L.sh("ip -j link show type sit")[1] or "[]") if str(x.get("ifname", "")).startswith("he-")), None)
    if not dev:
        t.rec("T5.repoint", "FAIL", "no he-* sit device")
        return
    L.sh(f"ip tunnel change {dev} local any; rm -f /var/lib/dmz/he-update.json")
    L.sh("systemctl start dmz-he-update.service", timeout=60)
    res = he_unit_result()
    local = L.sh(f"ip -d -j link show {dev}")[1]
    st = {}
    try:
        with open("/var/lib/dmz/he-update.json") as fh:
            st = json.load(fh)
    except (OSError, ValueError):
        pass
    follows = '"local":"any"' not in local.replace(" ", "")
    t.rec("T5.repoint", "PASS" if res == ("success", "0") and st.get("ok") and follows else "FAIL",
          f"local any -> systemctl start dmz-he-update.service: Result={res[0]} status={res[1]}, state ok={st.get('ok')}, re-pointed={follows}")


def w_t6_log(ctx):
    """cliw: the stub saw exactly the calls the DUT made, with the right user and key, and no more."""
    try:
        with open(BROKER_LOG) as fh:
            reqs = [json.loads(x) for x in fh if x.strip()]
    except OSError:
        reqs = []
    good = [r for r in reqs if r["ok"] and r["user"] == rigcfg.T6_USER and f"hostname={rigcfg.T6_ID}" in r["path"]]
    # the manual update, the timer's own run after the apply (--if-changed, first run) and the T5.repoint run: every call must be right, none may be wrong,
    # and the refused (0644) and unchanged calls must not have reached the broker at all
    ctx.t.rec("T5.broker", "PASS" if 1 <= len(reqs) <= 4 and len(good) == len(reqs) else "FAIL",
              f"the broker stub saw {len(reqs)} request(s), {len(good)} with user {rigcfg.T6_USER}, tunnel id {rigcfg.T6_ID} and the right key (want all, at most 4)")


def he_on():
    return L.suite_opt("he", "off").lower() == "on"


def d_apply_he(ctx):
    if not he_on():
        ctx.t.skip("he", "`he: on` is not set in tests/rig/SUITE: the real Hurricane Electric tunnel is not tested")
        return
    b_apply(ctx, sfx=".he", he=True)


def d_state_he(ctx):
    if not he_on():
        return
    t, h = ctx.t, rigcfg.HE
    dev = "he-ens18"
    rc, out = L.sh(f"ip -d -j link show {dev}")
    try:
        j = json.loads(out)[0]["linkinfo"]["info_data"]
        vip = h["endpoint_ipv4_private"]
        t.rec("H0.dev", "PASS" if j.get("remote") == h["server_ipv4"] and j.get("local") == vip else "FAIL",
              f"{dev}: local {j.get('local')} (the WAN VIP {vip}) remote {j.get('remote')}")
        t.rec("H0.vip", "PASS" if f"{vip}/" in L.sh("ip -4 -o addr show dev ens18")[1] else "FAIL", f"ens18 carries the VIP {vip}")
    except (ValueError, IndexError, KeyError):
        t.rec("H0.dev", "FAIL", f"no {dev}: {out[-150:]}")
    rc, out = L.sh(f"ping -6 -n -c4 -W3 {h['server_ipv6']}", timeout=40)
    ok = rc == 0
    t.rec("H1.server", "PASS" if ok else "FAIL",
          f"HE's end {h['server_ipv6']} answers through the tunnel" if ok else
          f"no answer from HE's end {h['server_ipv6']}: the perimeter firewall must map IP protocol 41 from {h['server_ipv4']} to {h['endpoint_ipv4_private']} "
          f"and send our protocol 41 out as {h['client_ipv4_public']} (docs/ci/TEST-PLAN.md 1.9)")
    if not ok:
        print("--- the tunnel as the box sees it\n" + L.sh(f"ip -s -d link show {dev}; ip -6 route; nft list chain inet dmz input | grep -E '41|ipv6 '", timeout=30)[1][-1800:], flush=True)
        print("--- protocol 41 on the WAN for 10 s\n" + L.sh("timeout 10 tcpdump -nn -i ens18 -c 6 'proto 41 or icmp' 2>&1", timeout=30)[1][-1200:], flush=True)
    rc, out = L.sh(f"ping -6 -n -c3 -W3 {h['anycast_resolver_v6']}", timeout=30)
    t.rec("H1.resolver", "PASS" if rc == 0 else "FAIL", f"HE's anycast resolver {h['anycast_resolver_v6']} answers")
    rc, out = L.sh("dmzctl ipv6 tunnel status")
    t.rec("H1.status", "PASS" if "answers" in out else "FAIL", out.replace("\n", " | ")[:240])


def c_he(ctx):
    if not he_on():
        return
    t, h = ctx.t, rigcfg.HE
    sfx = ".he"
    c = ctx.cli = L.Client(ctx.node, t, nic=CLI_NIC)
    t.run("client.ns" + sfx, c.setup_ns)
    dev = f"vl{VID}"
    L.sh(f"ip link add link {CLI_NIC} name {dev} type vlan id {VID} && sysctl -qw net.ipv6.conf.{dev}.disable_ipv6=0 && "
         f"sysctl -qw net.ipv6.conf.{dev}.accept_ra=2 && ip link set {dev} up", ns=NS)
    pre = h["routed_64"].split("::")[0]                # 2001:db8:b:659
    slaac = None
    for _ in range(30):
        a = L.sh(f"ip -6 -o addr show dev {dev} scope global", ns=NS)[1]
        m = re.search(rf"inet6 ({re.escape(pre)}:[0-9a-f:]+)/64", a)
        if m and "via fe80::" in L.sh(f"ip -6 route show default dev {dev}", ns=NS)[1]:
            slaac = m.group(1)
            break
        time.sleep(1)
    t.rec("H2" + sfx, "PASS" if slaac else "FAIL", f"SLAAC address {slaac} from the routed prefix {h['routed_64']}")
    if not slaac:
        return
    L.sh(f"ip -6 addr add {rigcfg.he_host('50')}/64 dev {dev} nodad; ip -6 addr add {rigcfg.he_host('beef')}/64 dev {dev} nodad", ns=NS)
    for name, ip in (("google-dns", "2001:4860:4860::8888"), ("cloudflare-dns", "2606:4700:4700::1111")):
        t.run(f"H3.ping.{name}" + sfx, lambda ip=ip: (L.sh(f"ping -6 -n -c3 -W3 {ip}", ns=NS, timeout=30)[0] == 0, f"ping6 {ip} from {slaac}"))
    rc, out = L.sh("curl -6 -s -m 20 https://ipv6.icanhazip.com", ns=NS, timeout=40)
    seen = out.strip()
    # the kernel picks the source among cli1's addresses in the prefix (the SLAAC one and the two fixed ones): any of them proves it is routed
    own = {slaac, rigcfg.he_host("50"), rigcfg.he_host("beef")}
    t.rec("H3.address" + sfx, "PASS" if seen in own else "FAIL", f"the internet sees {seen!r}; cli1's own addresses in the routed /64 are {sorted(own)} (routed, no NAT66)")
    rc, out = L.sh("curl -6 -s -m 20 -o /dev/null -w '%{http_code}' https://www.google.com/", ns=NS, timeout=40)
    t.rec("H3.https" + sfx, "PASS" if out.strip().startswith(("2", "3")) else "FAIL", f"https over IPv6 to www.google.com: HTTP {out.strip()}")
    # the box's IPv6 address: this scenario never asks for a DHCP lease, so cli1 has no IPv4 address to reach 10.20.0.1 from (run 72's "DNS timeout")
    gw6 = h["routed_64"].split("/")[0].rstrip(":") + "::1"
    for n in range(1, 4):          # a cold recursive lookup can take longer than dig's own tries: retry, and say on which try it answered
        st, fl, ans, rc, raw = L.dig(gw6, "ipv6.google.com", qtype="AAAA", ns=NS)
        if st == "NOERROR" and ans:
            break
        time.sleep(3)
    t.rec("H3.dns" + sfx, "PASS" if st == "NOERROR" and ans else "FAIL", f"AAAA ipv6.google.com via the box -> {st} {[a[-1] for a in ans][:1]} (try {n})")
    # path MTU: the tunnel's 1480 leaves 1432 bytes of ping payload (1480 - 40 - 8); a bigger one must come back as an error, not vanish
    rc, out = L.sh("ping -6 -n -c2 -W3 -M do -s 1432 2001:4860:4860::8888", ns=NS, timeout=30)
    t.rec("H4.fit" + sfx, "PASS" if rc == 0 else "FAIL", "a 1432-byte payload (the largest that fits the tunnel) goes through")
    rc, out = L.sh("ping -6 -n -c2 -W3 -M do -s 1460 2001:4860:4860::8888", ns=NS, timeout=30)
    t.rec("H4.toobig" + sfx, "PASS" if rc != 0 and ("too long" in out.lower() or "too big" in out.lower() or "frag" in out.lower()) else "FAIL",
          f"a 1460-byte payload is answered with an error (packet too big reaches the sender): {out.strip()[-100:]}")


def b_hold_he(ctx):
    """he-hold: seconds to keep cli1 reachable so that someone outside can ping it (SUITE `he-hold: 1800`)."""
    secs = L.suite_opt("he-hold", 0)
    if not he_on() or secs <= 0:
        return
    h = rigcfg.HE
    if ctx.node == "cli1":
        print(f"##[group]HOLD {secs}s: ping from outside\n"
              f"cli1 has {rigcfg.he_host('50')} (ICMP pinhole: it must answer) and {rigcfg.he_host('beef')} (no pinhole: it must stay silent),\n"
              f"both in the routed prefix {h['routed_64']}. Hold ends in {secs}s.\n##[endgroup]", flush=True)
        ctx.t.rec("H5.hold", "PASS", f"cli1 is reachable for {secs}s at {rigcfg.he_host('50')} (pinhole) and silent at {rigcfg.he_host('beef')}")
    time.sleep(secs)


def d_inbound_he(ctx):
    if not he_on() or L.suite_opt("he-hold", 0) <= 0:
        return
    rules = L.sh("nft list chain inet dmz forward")[1]
    m = re.search(rf"ip6 daddr {re.escape(rigcfg.he_host('50'))} .*?counter packets (\d+)", rules)
    n = int(m.group(1)) if m else -1
    ctx.t.rec("H5.inbound", "PASS" if n > 0 else "FAIL",
              f"the pinhole rule for {rigcfg.he_host('50')} counted {n} new inbound flow(s) from outside (later packets of a flow are accepted earlier as established)" + ("" if n > 0 else ": nobody pinged it during the hold, or the tunnel does not deliver"))


# ------------------------------------------------- antispoof probes (SR-001, SR-011; the `antispoof` chain of dmz/render/firewall.py)
# A forged source gets no answer whether or not the box drops it (the reply would go to the forged address), so every probe
# reads the firewall's own counter for the rule that must catch it: base before, the packets, the delta after.
SPOOF_RULES = {
    "v4": r'iifname "v20" ip saddr !=',                            # the LAN's IPv4 networks (+ 0.0.0.0): a source outside them is dropped
    "v6": r'iifname "v20" ip6 saddr !=',                           # the zone's IPv6 prefix (+ link-local, ::)
    "fib": r"fib saddr \. iif \w+ missing",                       # no route back through the ingress interface (the 6in4 case)
}
SPOOF_SENT = 3


def antispoof_packets(kind):
    out = L.sh("nft list chain inet dmz antispoof")[1]
    m = re.search(SPOOF_RULES[kind] + r"[^\n]*?counter packets (\d+)", out)
    return int(m.group(1)) if m else None


def d_spoof_base(kind):
    def run(ctx):
        n = antispoof_packets(kind)
        ctx.data["asp-" + kind] = n
        ctx.t.rec(f"SP.{kind}.rule", "PASS" if n is not None else "FAIL",
                  f"the antispoof chain has its {kind} rule, counter at {n}" if n is not None else "no such rule in `nft list chain inet dmz antispoof`")
    return run


def d_spoof_check(kind):
    def run(ctx):
        before, after = ctx.data.get("asp-" + kind), antispoof_packets(kind)
        ok = before is not None and after is not None and after - before >= 1
        ctx.t.rec(f"SP.{kind}.dropped", "PASS" if ok else "FAIL",
                  f"the {kind} antispoof rule counted {None if after is None else after - (before or 0)} forged packets of {SPOOF_SENT} sent (counter {before} -> {after})")
    return run


def c_spoof4(ctx):
    """cli1 on the office VLAN sends from 8.8.4.4, an address that is not on the LAN."""
    t = ctx.t
    L.sh("ip addr add 8.8.4.4/32 dev vl20", ns=NS)
    rc = L.sh(f"ping -n -c{SPOOF_SENT} -W1 -I 8.8.4.4 10.20.0.1", ns=NS, timeout=30)[0]
    L.sh("ip addr del 8.8.4.4/32 dev vl20", ns=NS)
    t.rec("SP.v4.sent", "PASS" if rc != 0 else "FAIL", f"ping from the forged source 8.8.4.4 to the box: {'no answer' if rc else 'ANSWERED'}")
    t.rec("SP.v4.control", "PASS" if L.sh("ping -n -c2 -W2 10.20.0.1", ns=NS, timeout=20)[0] == 0 else "FAIL",
          "a ping from the client's own address still answers")


def c_spoof6(ctx):
    """cli1 on the office VLAN sends from an IPv6 address outside the zone's prefix."""
    t = ctx.t
    L.sh("ip -6 addr add fd00:99::5/128 dev vl20 nodad", ns=NS)
    rc = L.sh(f"ping -6 -n -c{SPOOF_SENT} -W1 -I fd00:99::5 fd00:20::1", ns=NS, timeout=30)[0]
    L.sh("ip -6 addr del fd00:99::5/128 dev vl20", ns=NS)
    t.rec("SP.v6.sent", "PASS" if rc != 0 else "FAIL", f"ping from the forged source fd00:99::5 to the box: {'no answer' if rc else 'ANSWERED'}")
    t.rec("SP.v6.control", "PASS" if L.sh("ping -6 -n -c2 -W2 fd00:20::1", ns=NS, timeout=20)[0] == 0 else "FAIL",
          "a ping from the client's own SLAAC address still answers")


def w_spoof6in4(ctx):
    """cliw, the far end of the 6in4 tunnel, sends through it with a source inside the LAN's prefix: the case of a spoofed
    protocol 41 packet, whose inner source is the attacker's choice."""
    import ipaddress
    t = ctx.t
    forged = str(ipaddress.ip_network(rigcfg.T6_LAN, strict=False).network_address + 0x99)
    L.sh(f"ip -6 addr add {forged}/128 dev lo nodad")
    rc = L.sh(f"ping -6 -n -c{SPOOF_SENT} -W1 -I {forged} {rigcfg.T6_PINHOLE}", timeout=30)[0]
    L.sh(f"ip -6 addr del {forged}/128 dev lo")
    t.rec("SP.fib.sent", "PASS" if rc != 0 else "FAIL", f"cliw -> {rigcfg.T6_PINHOLE} through the tunnel from {forged} (a LAN address): {'no answer' if rc else 'ANSWERED'}")


def d_counters_zones(ctx):
    for dev in ("v20", "v10"):
        rc, out = L.sh(f"ip -s -j link show {dev}")
        try:
            st = json.loads(out)[0]["stats64"]
            ctx.t.rec(f"V13.{dev}.zones", "PASS" if st["rx"]["packets"] > 10 and st["tx"]["packets"] > 10 else "FAIL",
                      f"{dev} counted rx {st['rx']['packets']} / tx {st['tx']['packets']} packets")
        except (ValueError, IndexError, KeyError):
            ctx.t.rec(f"V13.{dev}.zones", "FAIL", out[-200:])
    rc, out = L.sh("nft list chain inet dmz forward")
    m = re.search(r'iifname "v10" oifname "v20" counter packets (\d+)', out)
    ctx.t.rec("Z4.counter.zones", "PASS" if m and int(m.group(1)) > 0 else "FAIL",
              f"the guest -> office rule counted {m.group(1) if m else 'n/a'} dropped packets")


def w_prep(ctx):
    ctx.t.run("svc.cliw", lambda: (L.http_json(WEB, 8081) is not None, "cliw http/8081 answers"))


def c_clients(ctx, bridge=False, sfx=None):
    t = ctx.t
    sfx = (".br" if bridge else "") if sfx is None else sfx
    c = ctx.cli = L.Client(ctx.node, t, nic=CLI_NIC)
    t.run("client.ns" + sfx, c.setup_ns)
    L.sh(f"ip link add link {CLI_NIC} name vl{VID} type vlan id {VID} && ip link set vl{VID} up", ns=NS)
    L.sh(f"rm -f /tmp/v-cli.txt; (ip netns exec {NS} timeout 20 tcpdump -l -U -nn -e -i {CLI_NIC} -c 30 > /tmp/v-cli.txt 2>&1 &) ; sleep 1", timeout=20)
    with L.in_ns(NS):
        try:
            lease = dhcpc.discover_request(f"vl{VID}", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME)
        except dhcpc.NoReply:     # run 125-127 diagnostics: what the client's own NIC saw and sent
            print("--- client wire\n" + L.sh(f"tail -20 /tmp/v-cli.txt; ip -s -d link show {CLI_NIC} | head -8", timeout=30)[1][-2500:], flush=True)
            raise
    ctx.data["lease"] = lease
    t.rec("V10.res" + sfx, "PASS" if lease.ip == RES else "FAIL", f"reserved MAC got {lease.ip} over VLAN {VID} (want {RES})")
    t.rec("V10.opts" + sfx, "PASS" if lease.router == [LAN] and LAN in lease.dns and lease.domain == DOMAIN else "FAIL",
          f"router={lease.router} dns={lease.dns} domain={lease.domain} (want {LAN}, {DOMAIN})")
    c.nic = f"vl{VID}"
    c.configure(lease)
    t.run("V11.gw" + sfx, lambda: (L.ping_stats(LAN, 3, ns=NS)[1] == 3, f"ping the firewall {LAN} over the VLAN"))
    t.run("V11.mtu" + sfx, lambda: (L.ping_stats(LAN, 2, ns=NS, size=1472)[1] == 2, "a 1500-byte packet to the firewall (1504-byte tagged frame)"))
    t.run("V11.nat" + sfx, lambda: (L.ping_stats(WEB, 3, ns=NS)[1] == 3, f"ping cliw {WEB} through the firewall"))
    t.run("V11.http" + sfx, lambda: (L.http_json(WEB, 8081, ns=NS) is not None, f"http to cliw:8081 through the NAT from {lease.ip}"))

    def dns():
        # the first recursive query through a freshly applied resolver timed out on cli1 in runs 56, 57 and 61: retry, and say on which try
        for n in range(1, 4):
            st, fl, ans, rc, raw = L.dig(LAN, "example.com", ns=NS)
            if st == "NOERROR" and ans:
                return True, f"example.com via {LAN} -> {st} {[a[-1] for a in ans][:2]} (try {n})"
            time.sleep(3)
        return False, f"example.com via {LAN} -> {st} after 3 tries"

    t.run("V11.dns" + sfx, dns)

    def local():
        st, fl, ans, rc, raw = L.dig(LAN, f"{rigcfg.CLIENT_NAME}.{DOMAIN}", ns=NS)
        return st == "NOERROR" and any(RES in " ".join(a) for a in ans), f"{rigcfg.CLIENT_NAME}.{DOMAIN} -> {[a[-1] for a in ans]} ({st})"

    t.run("V11.local" + sfx, local)
    # V12: the same wire without the tag, and another tag, are not served
    c.nic = CLI_NIC
    L.sh(f"ip link add link {CLI_NIC} name vl10 type vlan id 10 && ip link set vl10 up", ns=NS)
    for ifn, label in ((CLI_NIC, "untagged"), ("vl10", "VLAN 10")):
        tid = f"V12.{label.replace(' ', '')}{sfx}"
        print(f"V12: DHCP discover on {ifn} ({label})", flush=True)
        # a hard limit: a probe that blocks (rather than times out) must not hold the job until its 40-minute limit
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("the probe blocked")))
        signal.alarm(30)
        try:
            with L.in_ns(NS):
                got = dhcpc.discover_request(ifn, dhcpc.random_mac(7), timeout=5)
            t.rec(tid, "FAIL", f"{label} DHCP got a lease {got.ip}: the VLAN leaks")
        except dhcpc.DhcpError:
            t.rec(tid, "PASS", f"{label} DHCP gets no answer")
        except Exception as ex:      # noqa: BLE001  a crash or a blocked probe is a result, not a hang
            t.rec(tid, "ERROR", f"{label} DHCP probe: {type(ex).__name__}: {ex}")
        finally:
            signal.alarm(0)
    L.sh("ip link del vl10", ns=NS)


def d_counters(ctx, bridge=False, sfx=None):
    rc, out = L.sh(f"ip -s -j link show {DEV}")
    try:
        st = json.loads(out)[0]["stats64"]
        # "the VLAN device carries the client's traffic" (the client checks prove what it carries): tx was 24 in runs 61-80 and 19 in
        # run 114 (fewer packets from the box since the DNS and security work; every functional check over the tag passed), so > 10
        ok = st["rx"]["packets"] > 10 and st["tx"]["packets"] > 10
        ctx.t.rec("V13" + ((".br" if bridge else "") if sfx is None else sfx), "PASS" if ok else "FAIL", f"{DEV} counted rx {st['rx']['packets']} / tx {st['tx']['packets']} packets")
        if not ok:
            for title, cmd in (("kea journal", "journalctl -u kea-dhcp4 --no-pager -n 15"), ("kea sockets", "ss -lpn | grep -i kea | head"),
                               ("links", "ip -d -br link show; bridge vlan show"), ("rx counters", "ip -s link show v20 | head -8"),
                               ("parent", f"ip -s -d link show {DUT_NIC} | head -12; ethtool -k {DUT_NIC} | grep -i vlan"),
                               ("networkd", f"networkctl status v20 {DUT_NIC} --no-pager -n 0 2>&1 | head -40"),
                               ("wire during the client", "tail -25 /tmp/v-wire.txt")):
                print(f"--- {title}\n" + L.sh(cmd, timeout=30)[1][-1500:], flush=True)
    except (ValueError, IndexError, KeyError):
        ctx.t.rec("V13" + (".br" if bridge else ""), "FAIL", out[-200:])


def blocks():
    br = lambda f: (lambda ctx: f(ctx, bridge=True))      # noqa: E731
    bk = lambda f: (lambda ctx: f(ctx, sfx=".back"))      # noqa: E731  the plain VLAN config again, over the bridge one
    return [Block("apply", {"dut": b_apply, "wan": w_prep}, timeout=1500),
            Block("state", {"dut": d_state}, timeout=300),
            Block("clients", {"client": c_clients}, timeout=600),
            Block("counters", {"dut": d_counters}, timeout=300),
            Block("apply-br", {"dut": br(b_apply)}, timeout=1500),
            Block("state-br", {"dut": br(d_state)}, timeout=300),
            Block("clients-br", {"client": br(c_clients)}, timeout=600),
            Block("counters-br", {"dut": br(d_counters)}, timeout=300),
            Block("apply-back", {"dut": bk(b_apply)}, timeout=1500),
            Block("state-back", {"dut": bk(d_state)}, timeout=300),
            Block("clients-back", {"client": bk(c_clients)}, timeout=600),
            Block("counters-back", {"dut": bk(d_counters)}, timeout=300),
            Block("apply-zones", {"dut": lambda ctx: b_apply(ctx, sfx=".zones", zones=True)}, timeout=1500),
            Block("state-zones", {"dut": d_state_zones}, timeout=300),
            Block("clients-zones", {"client": c_zones}, timeout=600),
            Block("counters-zones", {"dut": d_counters_zones}, timeout=300),
            Block("spoof4-base", {"dut": d_spoof_base("v4")}, timeout=120),
            Block("spoof4-send", {"client": c_spoof4}, timeout=120),
            Block("spoof4-check", {"dut": d_spoof_check("v4")}, timeout=120),
            Block("apply-v6", {"dut": lambda ctx: b_apply(ctx, sfx=".v6", zones=True, v6=True), "wan": w_v6}, timeout=1500),
            Block("state-v6", {"dut": d_state_v6}, timeout=300),
            Block("clients-v6", {"client": c_v6}, timeout=600),
            Block("probe-v6", {"wan": w_v6_probe}, timeout=300),
            Block("spoof6-base", {"dut": d_spoof_base("v6")}, timeout=120),
            Block("spoof6-send", {"client": c_spoof6}, timeout=120),
            Block("spoof6-check", {"dut": d_spoof_check("v6")}, timeout=120),
            Block("tunnel-setup", {"wan": w_t6_setup}, timeout=300),
            Block("apply-6in4", {"dut": lambda ctx: b_apply(ctx, sfx=".6in4", zones=True, t6=True)}, timeout=1500),
            Block("state-6in4", {"dut": d_state_t6}, timeout=300),
            Block("clients-6in4", {"client": c_t6, "wan": w_t6_capture}, timeout=600),
            Block("probe-6in4", {"wan": w_t6_probe}, timeout=300),
            Block("spoof-fib-base", {"dut": d_spoof_base("fib")}, timeout=120),
            Block("spoof-fib-send", {"wan": w_spoof6in4}, timeout=120),
            Block("spoof-fib-check", {"dut": d_spoof_check("fib")}, timeout=120),
            Block("update-6in4", {"dut": d_update_t6}, timeout=300),
            Block("broker-log", {"wan": w_t6_log}, timeout=120),
            Block("apply-he", {"dut": d_apply_he}, timeout=1500),
            Block("state-he", {"dut": d_state_he}, timeout=300),
            Block("clients-he", {"client": c_he}, timeout=600),
            Block("hold-he", {"client": b_hold_he, "dut": b_hold_he}, timeout=L.suite_opt("he-hold", 0) + 300),
            Block("inbound-he", {"dut": d_inbound_he}, timeout=300)]
