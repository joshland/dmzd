#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The BGP rig fixture (Q-RTG-1, docs/dev/design/bird-routing.md "The BGP rig plan"). WRITTEN, NOT RUN on a rig.

One fixture per client (cli2 for the single node, cli1 for the vip-ha pair, sa-cli for the shared-WAN pair): three kinds of namespace on the client, all from one
generator, pure functions that return text and command lists (tests/test_bgp_fixture.py checks them, and parses the BIRD file with a real `bird -p`).

    core    a router on the zone's L2 (a macvlan of the client's LAN NIC with its own MAC), BIRD, AS 65100, peering with the DUT address(es); it announces the
            permitted networks, one that the DUT's import filter must refuse, and (one block) the default route; it forwards between its LAN side and the far hosts
    far1, far2  hosts behind core (veth), 10.200.1.10 and 10.200.2.10, a default route via core: the remote networks only BGP makes reachable
    (lan)   the existing LAN client, which must reach far1 and far2 through the DUT

Everything is named with the prefix `bgp` so a teardown removes exactly what the fixture made.
"""
import ipaddress

CORE_ASN = 65100
DUT_ASN = 65001                       # what the rig documents give `routing.bgp.asn`
CORE_NS = "bgpcore"
FAR = {"far1": ("bgpfar1", "10.200.1.0/24", "10.200.1.10", "10.200.1.1"),
       "far2": ("bgpfar2", "10.200.2.0/24", "10.200.2.10", "10.200.2.1")}
REFUSED = "10.200.9.0/24"             # announced by core, refused by the DUT's import filter (B2)
PERMITTED = ("10.200.1.0/24", "10.200.2.0/24")
CORE_HOST = 31                        # the core's address in the zone: <zone prefix>.31


def core_address(lan_net):
    """The core's address inside the zone's network (`.31`), as a string without a prefix length."""
    n = ipaddress.ip_network(lan_net, strict=False)
    return str(n.network_address + CORE_HOST)


def core_conf(router_id, peers, announce=PERMITTED + (REFUSED,), default_route=False, log="syslog all", learn_default=True):
    """BIRD config of the core router. `peers` is a list of (name, address, asn); the core announces `announce` (static blackhole routes that its kernel table
    also carries as real routes towards far1 and far2 through the connected veths) and, with `default_route`, 0.0.0.0/0. It imports everything the DUT sends
    into its own table and keeps it out of the kernel table (the core must keep forwarding to the far hosts itself), except, with `learn_default` (the field
    shape, owner 2026-11-25: the routers behind the firewall take their default route from it over BGP), the default route the DUT announces
    (`default_originate`, R-RTG-7): that one goes into the core's kernel table and is its only way to anything beyond the LAN. There is no `protocol direct`: the announced
    networks 10.200.1.0/24 and 10.200.2.0/24 are also connected on the core (the far veths), and a direct route beats a static one in BIRD (preference 240 against
    200), so the static announcement would never be the best route and `export where source = RTS_STATIC` would announce nothing for them (rig run 458)."""
    kexport = "where source = RTS_BGP && net = 0.0.0.0/0" if learn_default else "none"
    routes = [f"    route {p} blackhole;" for p in announce]
    if default_route:
        routes.append("    route 0.0.0.0/0 blackhole;")
    proto = []
    for name, addr, asn in peers:
        proto.append(f"""protocol bgp {name} {{
    local as {CORE_ASN};
    neighbor {addr} as {asn};
    ipv4 {{
        import all;
        export where source = RTS_STATIC;
    }};
}}""")
    return f"""log {log};
router id {router_id};
protocol device {{
}}
protocol kernel {{
    ipv4 {{
        import none;
        export {kexport};
    }};
}}
protocol static announce {{
    ipv4;
{chr(10).join(routes)}
}}
{chr(10).join(proto)}
"""


def setup_commands(lan_nic, lan_net, lan_prefixlen, lan_gateway, parent_ns=None, static_default=False):
    """The `ip` commands that build the fixture on a client, in order. lan_gateway is the DUT's address the far hosts' return traffic must reach the LAN through:
    core has a route to the LAN clients through it (the DUT's LAN address), and the far hosts reach the LAN through core."""
    core = core_address(lan_net)
    pn = f"-n {parent_ns} " if parent_ns else ""       # the client's LAN NIC may already sit in a namespace (the rig's `lan`)
    cmds = [f"ip netns add {CORE_NS}",
            f"ip {pn}link add bgpcore0 link {lan_nic} type macvlan mode bridge",
            f"ip {pn}link set bgpcore0 netns {CORE_NS}",
            f"ip -n {CORE_NS} addr add {core}/{lan_prefixlen} dev bgpcore0",
            f"ip -n {CORE_NS} link set bgpcore0 up",
            f"ip -n {CORE_NS} link set lo up",
            f"ip netns exec {CORE_NS} sysctl -qw net.ipv4.ip_forward=1"]
    for name, (ns, net, host, gw) in FAR.items():
        plen = ipaddress.ip_network(net).prefixlen
        cmds += [f"ip netns add {ns}",
                 f"ip link add {name}-c type veth peer name {name}-h",
                 f"ip link set {name}-c netns {CORE_NS}",
                 f"ip link set {name}-h netns {ns}",
                 f"ip -n {CORE_NS} addr add {gw}/{plen} dev {name}-c",
                 f"ip -n {CORE_NS} link set {name}-c up",
                 f"ip -n {ns} addr add {host}/{plen} dev {name}-h",
                 f"ip -n {ns} link set {name}-h up",
                 f"ip -n {ns} link set lo up",
                 f"ip -n {ns} route add default via {gw}"]
    if static_default:   # without it (the default) the core's only default route is the one BGP brings from the DUT (core_conf learn_default)
        cmds.append(f"ip -n {CORE_NS} route add default via {lan_gateway}")
    return cmds


def client_route_command(client_ip, lan_gateway):
    """Make the return path of the far hosts symmetric: the core sends the LAN client's address to the DUT instead of straight across the shared L2 (otherwise the
    DUT sees only one direction of every flow and conntrack drops the TCP ACKs)."""
    return f"ip -n {CORE_NS} route replace {client_ip}/32 via {lan_gateway} dev bgpcore0"


def kernel_default(text):
    """`ip route show default` in a namespace -> (gateway, proto) of its default route, or (None, None). proto is "bird" when BGP put it there."""
    for ln in (text or "").splitlines():
        tok = ln.split()
        if tok[:1] == ["default"]:
            gw = tok[tok.index("via") + 1] if "via" in tok else None
            proto = tok[tok.index("proto") + 1] if "proto" in tok else "boot"
            return gw, proto
    return None, None


def teardown_commands():
    """Remove exactly what setup_commands made (the veth ends go with their namespaces; the macvlan goes with the core's)."""
    return [f"ip netns del {ns}" for ns in [FAR[k][0] for k in FAR] + [CORE_NS]]


def echo_server_command(ns, port=7007):
    """A TCP echo on a far host (the effectiveness probe B4 connects to it from the LAN client through the DUT)."""
    return f"ip netns exec {ns} python3 -c \"import socketserver as s;exec('class H(s.BaseRequestHandler):\\n def handle(self):\\n  d=self.request.recv(4096)\\n  self.request.sendall(d)');s.ThreadingTCPServer.allow_reuse_address=True;s.ThreadingTCPServer(('0.0.0.0',{port}),H).serve_forever()\""


def scale_announce(count, base="10.224.0.0"):
    """B9: `count` /24 prefixes starting at `base` (10.224.0.0/24, 10.224.1.0/24, ...), as announce routes."""
    b = int(ipaddress.ip_address(base))
    return tuple(str(ipaddress.ip_address(b + i * 256)) + "/24" for i in range(count))


def parse_protocols(text):
    """`birdc show protocols` -> {name: state} for the BGP protocols (state is the Info column: Established, Active, Connect ...)."""
    out = {}
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 6 and p[1] == "BGP":
            out[p[0]] = p[5] if len(p) > 5 else ""
    return out


def routes_of(text):
    """`birdc show route` (or `ip route`) text -> the set of destination prefixes found at the start of a line."""
    pref = set()
    for ln in (text or "").splitlines():
        tok = ln.split()
        if tok:
            try:
                pref.add(str(ipaddress.ip_network(tok[0], strict=False)))
            except ValueError:
                pass
    return pref
