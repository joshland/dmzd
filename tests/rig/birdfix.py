#!/usr/bin/env python3
"""K10: the BGP fixture. hosta (the DUT, `routing: bird`) peers with a plain router on cliw ("fixture", AS 65010) over a
WireGuard tunnel. The fixture announces 10.231.1.0/24 and 10.231.2.0/24 (blackhole routes; private, since R-BGP-11 refuses the documentation
ranges as martians: run 1637 learned nothing from 192.0.2.0/24 and 198.51.100.0/24); hosta's `remote_prefixes`
admit only one of them, so the import filter is visible. Pure config generators (unit tested, and run against a real
bird in tests/test_bird_fixture.py).
"""
import copy

DUT_ASN = 65001
FIX_ASN = 65010
NS = "bgp"
TUNNEL = "wgb0"
PORT = 51822
TRANSIT = "10.99.255.8/30"
HOST_END = "10.99.255.9"          # the DUT's BGP source: the host end of the transit /30 (ns_ip is .10)
DUT_ADDR, FIX_ADDR = "172.31.2.1", "172.31.2.2"
PREFIXES = ("10.231.1.0/24", "10.231.2.0/24")
BIRD_CONF = "/etc/dmz/bird.conf"


def vpn_block(fixture_pub, prefixes):
    """The `vpn.bgp` namespace: one tunnel, one BGP peer whose remote_prefixes are the import filter."""
    return {"transit": TRANSIT, "tunnels": [{
        "name": TUNNEL, "listen_port": PORT, "address": f"{DUT_ADDR}/30",
        "policy": {"default": "deny", "rules": [{"action": "permit", "to": "lan", "proto": "tcp", "ports": [80]}]},
        "peers": [{"name": "fixture", "ip": FIX_ADDR, "public_key": fixture_pub,
                   "remote_prefixes": list(prefixes), "routing": "bird", "bgp_asn": FIX_ASN}],
    }]}


def with_bgp(cfg, router_id, fixture_pub, prefixes):
    cfg = copy.deepcopy(cfg)
    cfg.setdefault("vpn", {})[NS] = vpn_block(fixture_pub, prefixes)
    cfg["bird"] = {"router_id": router_id, "config_file": BIRD_CONF, "local_asn": DUT_ASN}
    return cfg


def set_prefixes(cfg, prefixes):
    for tn in cfg["vpn"][NS]["tunnels"]:
        for p in tn["peers"]:
            p["remote_prefixes"] = list(prefixes)


def operator_conf(router_id, lan_nic="ens19", include="/etc/bird/dmz-vpn.conf", log="syslog all"):
    """The operator-owned main config the role links to /etc/bird.conf (what dmz-example.conf suggests)."""
    return f"""log {log};
router id {router_id};
protocol device {{
}}
protocol direct lan_direct {{
    ipv4;
    interface "{lan_nic}";
}}
protocol kernel {{
    ipv4 {{
        import all;
        export where source = RTS_BGP;
    }};
}}
include "{include}";
"""


def fixture_conf(log="syslog all", neighbor=HOST_END):
    """The far router: announces both prefixes, imports everything, learns kernel routes only to resolve the neighbor."""
    routes = "\n".join(f"    route {p} blackhole;" for p in PREFIXES)
    return f"""log {log};
router id {FIX_ADDR};
protocol device {{
}}
protocol kernel {{
    ipv4 {{
        import all;
        export none;
    }};
}}
protocol static announce {{
    ipv4;
{routes}
}}
protocol bgp hosta {{
    local {FIX_ADDR} as {FIX_ASN};
    neighbor {neighbor} as {DUT_ASN};
    multihop 2;
    ipv4 {{
        import all;
        export where source = RTS_STATIC;
    }};
}}
"""
