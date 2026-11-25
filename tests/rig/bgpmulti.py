#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four BGP peers on one LAN, for the routing-DMZ phase (suite_o.py). Stdlib only. The owner's OpnSense has four BGP peers in a routing DMZ (2026-11-17); this is the rig
version on the single LAN zone of a VIP pair (HA with several zones is refused until Q-HA-30): four BIRD routers, each in its own namespace on a macvlan of the client's LAN
NIC, each with a far network behind it, each peering with both nodes of the pair.

Peer i (1..4): address <lan>.{30+i}, AS 65100+i, namespace bgppeer<i>, macvlan bgppeer<i>-0, far network 10.{210+i}.1.0/24 behind it (far host .10, gateway .1 in namespace
bgpmfar<i>). Each peer announces its own far network (the DUT must accept it) and also the far network of the NEXT peer (its `leak`: the DUT's per-peer import filter must
refuse it, so one peer can never hijack another's prefix). The shape of the setup follows bgpfix.py (one core, two far networks)."""
import ipaddress

N_PEERS = 4
BASE_HOST = 30            # peer i sits at <lan prefix>.{BASE_HOST + i}
BASE_ASN = 65100          # peer i is AS BASE_ASN + i
DUT_ASN = 65001


def peers(lan_net, n=N_PEERS):
    """[{name, ns, nic, addr, asn, far_ns, far_net, far_host, far_gw, leak}] for the n peers of a LAN network (a CIDR string)."""
    net = ipaddress.ip_network(lan_net, strict=False)
    out = []
    for i in range(1, n + 1):
        nxt = i % n + 1
        out.append({"name": f"peer{i}", "ns": f"bgppeer{i}", "nic": f"bgppeer{i}-0", "addr": str(net.network_address + BASE_HOST + i), "asn": BASE_ASN + i,
                    "far_ns": f"bgpmfar{i}", "far_net": f"10.{210 + i}.1.0/24", "far_host": f"10.{210 + i}.1.10", "far_gw": f"10.{210 + i}.1.1",
                    "leak": f"10.{210 + nxt}.1.0/24"})
    return out


def peer_conf(p, duts, log="syslog all", learn_default=True):
    """BIRD config of one peer. `duts` is a list of (name, address, asn): the nodes of the pair. The peer announces its far network and its leak (static blackhole routes that
    outrank nothing because there is no `protocol direct`, as in bgpfix.core_conf), and keeps what the DUT sends out of its kernel table, except the default route
    (`learn_default`, the field shape: the routers behind the firewall take their default from it over BGP, R-RTG-7)."""
    kexport = "where source = RTS_BGP && net = 0.0.0.0/0" if learn_default else "none"
    proto = "\n".join(f"""protocol bgp {name} {{
    local as {p['asn']};
    neighbor {addr} as {asn};
    ipv4 {{
        import all;
        export where source = RTS_STATIC;
    }};
}}""" for name, addr, asn in duts)
    return f"""log {log};
router id {p['addr']};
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
    route {p['far_net']} blackhole;
    route {p['leak']} blackhole;
}}
{proto}
"""


def setup_commands(ps, lan_nic, lan_prefixlen, lan_gateway, parent_ns=None, static_default=False):
    """The `ip` commands that build every peer and its far network on the client, in order (cf. bgpfix.setup_commands)."""
    pn = f"-n {parent_ns} " if parent_ns else ""
    cmds = []
    for p in ps:
        plen = ipaddress.ip_network(p["far_net"]).prefixlen
        gw, host = p["far_gw"], p["far_host"]
        cmds += [f"ip netns add {p['ns']}",
                 f"ip {pn}link add {p['nic']} link {lan_nic} type macvlan mode bridge",
                 f"ip {pn}link set {p['nic']} netns {p['ns']}",
                 f"ip -n {p['ns']} addr add {p['addr']}/{lan_prefixlen} dev {p['nic']}",
                 f"ip -n {p['ns']} link set {p['nic']} up",
                 f"ip -n {p['ns']} link set lo up",
                 f"ip netns exec {p['ns']} sysctl -qw net.ipv4.ip_forward=1",
                 f"ip netns add {p['far_ns']}",
                 f"ip link add {p['name']}-c type veth peer name {p['name']}-h",
                 f"ip link set {p['name']}-c netns {p['ns']}",
                 f"ip link set {p['name']}-h netns {p['far_ns']}",
                 f"ip -n {p['ns']} addr add {gw}/{plen} dev {p['name']}-c",
                 f"ip -n {p['ns']} link set {p['name']}-c up",
                 f"ip -n {p['far_ns']} addr add {host}/{plen} dev {p['name']}-h",
                 f"ip -n {p['far_ns']} link set {p['name']}-h up",
                 f"ip -n {p['far_ns']} link set lo up",
                 f"ip -n {p['far_ns']} route add default via {gw}"]
        if static_default:     # without it (the default) the peer's default route comes from the DUT over BGP (peer_conf learn_default)
            cmds.append(f"ip -n {p['ns']} route add default via {lan_gateway}")
    return cmds


def teardown_commands(ps):
    return [f"ip netns del {ns}" for p in ps for ns in (p["far_ns"], p["ns"])]


def client_route_commands(ps, client_ip, lan_gateway):
    """The return path of every far host goes through the DUT (the same reason as bgpfix.client_route_command)."""
    return [f"ip -n {p['ns']} route replace {client_ip}/32 via {lan_gateway} dev {p['nic']}" for p in ps]
