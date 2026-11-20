#!/usr/bin/env python3
"""Integration mesh: three rigs, three sites, two Hurricane Electric tunnels (ids `M.<id>` in the suite that runs these configs).

    rig-1   vip-ha   hosta, hostb (WAN VIP 10.77.5.170, LAN 10.50.17.0/24), cli1 behind them. HE tunnel 1 (the existing he.json tunnel,
                     local = the VIP, no update block).
    rig-2   single   hostc (WAN 10.77.5.162, LAN 10.200.17.0/24), cli2 behind it.
    rig-sa  shared-ha sa-a, sa-b (lease 10.77.9.170, LAN 10.100.17.0/24), sa-cli behind them. HE tunnel 2 (DMZ_RIG_HE_SA; the
                     values here are placeholders, shared WAN: local auto, update block with the username and /etc/dmz/he/update.secret).

Site-to-site WireGuard: one tunnel per link, each side listens on the link's port; the peers (keys, endpoints, remote prefixes) are added
after the apply by the suite (the keys are made on the node). Links:
    rig-1 <-> rig-2   172.31.11.0/30   port 51841   10.50.17.0/24 <-> 10.200.17.0/24
    rig-1 <-> rig-sa  172.31.12.0/30   port 51842   10.50.17.0/24 <-> 10.100.17.0/24
    rig-2 <-> rig-sa  172.31.13.0/30   port 51843   10.200.17.0/24 <-> 10.100.17.0/24
The isolated sync link 10.254.0.0/30 (hosta/hostb ens20, sa-a/sa-b ens20) is identical on purpose, and is in no tunnel and no policy.

Usage:
    mesh.py [--check]          generate the configs for every rig, print them to --out (default: a scratch dir), validate with --check
The sa rig's configs need DMZ_RIG_PROFILE=sa (rigcfg reads the profile at import): this script re-runs itself for them.
"""
import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import perftune  # noqa: E402

LAN = {"rig1": "10.50.17", "rig2": "10.200.17", "sa": "10.100.17"}
OLD_LAN = {"rig1": "192.168.17", "rig2": "192.168.88", "sa": "192.168.17"}
HE_SA = {                                  # tunnel 2 (the owner's account; the update password is /var/lib/dmz-rig/secrets/he-update.secret, copied to /etc/dmz/he/update.secret before the first apply: hesecrets.py)
    "tunnel_id": 1000001,
    "username": "he-user",
    "server_ipv4": "198.51.100.82",
    "client_ipv6": "2001:db8:1f18:32d::2/64",
    "server_ipv6": "2001:db8:1f18:32d::1",
    "routed_64": "2001:db8:1f19:32d::/64",
    "client_ipv4_public": "203.0.113.220",
    "update_url": "https://ipv4.tunnelbroker.net/nic/update",
}
import hesecrets as _hes
HE_SA.update(_hes.load_values_soft("DMZ_RIG_HE_SA", "he-sa.json"))   # the real values: Forgejo variable DMZ_RIG_HE_SA (JSON, same keys), else /var/lib/dmz-rig/secrets/he-sa.json
PASSWORD_FILE = "/etc/dmz/he/update.secret"
ACCOUNTING = os.environ.get("MESH_ACCOUNTING", "on") != "off"      # phase P: on; phase Q: off (suite_perf.py sets it before the configs are built)
QUEUES = max(1, min(os.cpu_count() or 2, 8))
SA_ISP_FIXTURE = "10.77.9.164"            # ispfix --profile sa on sa-isp (the second NIC): the shared WAN lease 10.77.9.170 is offered by it
S2S_LINKS = [                              # (name, side a rig, side b rig, a tunnel name, b tunnel name, transit /30 a, port)
    ("rig1-rig2", "rig1", "rig2", "s2s-rig2", "s2s-rig1", "172.31.11.1/30", 51841),
    ("rig1-sa", "rig1", "sa", "s2s-sa", "s2s-rig1", "172.31.12.1/30", 51842),
    ("rig2-sa", "rig2", "sa", "s2s-sa", "s2s-rig2", "172.31.13.1/30", 51843),
]
# the rigs' own site tunnels: which link (by index) each node carries, with its side of it
NODE_LINKS = {
    "rig1": {"hosta": [0, 1], "hostb": [0, 1]},
    "rig2": {"hostc": [0, 2]},
    "sa": {"hosta": [1, 2], "hostb": [1, 2]},
}
SIDE = {("rig1", 0): "a", ("rig2", 0): "b", ("rig1", 1): "a", ("sa", 1): "b", ("rig2", 2): "a", ("sa", 2): "b"}


def relan(obj, old, new):
    """Replace the LAN prefix in every string of the config (addresses only: `old.` followed by a host part)."""
    if isinstance(obj, dict):
        return {k: relan(v, old, new) for k, v in obj.items()}
    if isinstance(obj, list):
        return [relan(v, old, new) for v in obj]
    if isinstance(obj, str):
        return re.sub(r"(?<![0-9.])" + re.escape(old) + r"\.", new + ".", obj)
    return obj


def link_policy(peer_prefix):
    """What crosses a site tunnel (R-VPN-16, formula firewall.py: pol_ is the peer -> destination policy, inb_ the LAN -> peer policy). Open between the two
    LANs: the peer's packets may go to this site's LAN (`to: lan`), and this site's LAN packets may go to the peer (`from: lan`), any protocol. Anything
    else is denied. peer_prefix is the peer's LAN, the one the tunnel routes to (remote_prefixes); the rules name the local LAN, as the formula does."""
    rules = [{"action": "permit", "to": "lan"}]
    inbound = [{"action": "permit", "from": "lan"}]
    return {"default": "deny", "rules": rules, "inbound": {"default": "deny", "rules": inbound}}


def s2s_tunnels(rig, node):
    """The site tunnels this node carries: listen on the link port, own transit address, and the policy toward the peer site's LAN."""
    out = []
    for idx in NODE_LINKS[rig].get(node, []):
        name, a_rig, b_rig, a_tun, b_tun, transit_a, port = S2S_LINKS[idx]
        side = SIDE[(rig, idx)]
        if side == "a":
            tname, addr, peer_site = a_tun, transit_a, b_rig
        else:
            base = transit_a.split("/")[0].rsplit(".", 1)[0]
            tname, addr, peer_site = b_tun, f"{base}.2/30", a_rig
        out.append({"name": tname, "listen_port": port, "address": addr,
                    "policy": link_policy(f"{LAN[peer_site]}.0/24")})
    return out


V6_ROUTE_DEST = {"rig1": "fd00:dead:beef:1::/64", "sa": "fd00:dead:beef:2::/64"}      # phase M: the static IPv6 route's destination (ULA: overlaps nothing, no uplink)
V6_ROUTE_TARGET = {"rig1": "fd00:dead:beef:1::7", "sa": "fd00:dead:beef:2::7"}         # one address inside it, put on the client's lo
V6_ROUTE_VIA_HOST = "50"                                                                # the route's next hop: ::50 of the routed /64, the client's pinhole address


def v6_features(cfg, rig):
    """Phase M (MESH_V6=1, R-V6-13, R-RT-5, R-VPN-32): the site's HE routed /64 is carved by `ipv6.assign: 0` from `wan.ipv6.tunnel.routed` instead of
    being written as `ipv6.prefix` (the routed space is that one /64, so slot 0 is the same prefix and the render is byte for byte the explicit one), and
    the site carries a static IPv6 route through the client's ::50. A site without IPv6 (rig-2) is unchanged."""
    l6 = (cfg.get("lan") or {}).get("ipv6")
    t6 = ((cfg.get("wan") or {}).get("ipv6") or {}).get("tunnel")
    if not l6 or not t6 or "prefix" not in l6:
        return cfg
    routed = l6.pop("prefix")
    t6["routed"] = [routed]
    l6["assign"] = 0
    pre = routed.split("/")[0].rstrip(":")
    cfg["routes"] = list(cfg.get("routes") or []) + [{"to": V6_ROUTE_DEST[rig], "via": f"{pre}::{V6_ROUTE_VIA_HOST}"}]
    return cfg


def with_s2s(cfg, rig, node):
    cfg = copy.deepcopy(cfg)
    tunnels = s2s_tunnels(rig, node)
    cfg["vpn"] = {"remote": {"transit": "10.99.255.0/30", "tunnels": tunnels}}
    # accounting of the site tunnels (dmzd only; the failover phases F and G read the counters; the performance phases P and Q compare it on and off),
    # and the NIC queues: one combined queue per vCPU of the node, at most 8 (performance.queues -> ethtool -L on the LAN NICs)
    cfg["performance"] = {"tunnel_counters": ACCOUNTING, "queues": QUEUES}
    perftune.apply(cfg, perftune.requested(), QUEUES)       # the tuning campaign (SUITE `sysctl:`; none = unchanged)
    if os.environ.get("MESH_V6") == "1":                    # phase M only (suite_m.m_apply sets it); F, G, P and Q keep their configs
        cfg = v6_features(cfg, rig)
    return {"schema_version": 2, **cfg}


def he_update(cfg):
    """Shared-WAN HE tunnel 2 (schema v2 check_ha_ipv6: local auto, update required)."""
    w6 = {"mode": "tunnel", "tunnel": {
        "type": "he", "server_ipv4": HE_SA["server_ipv4"], "client_ipv6": HE_SA["client_ipv6"],
        "server_ipv6": HE_SA["server_ipv6"], "local_ipv4": "auto", "mtu": 1480,
        "update": {"tunnel_id": HE_SA["tunnel_id"], "username": HE_SA["username"], "password_file": PASSWORD_FILE,
                   "url": HE_SA["update_url"]}}}
    cfg["wan"]["ipv6"] = w6
    pre = HE_SA["routed_64"].split("/")[0].rstrip(":")
    cfg["lan"]["ipv6"] = {"prefix": HE_SA["routed_64"], "address": f"{pre}::{2 if cfg['_primary'] else 3}/64", "ra": True, "dns": "auto"}
    cfg["ha"]["vip"]["lan6"] = f"{pre}::1/64"
    cfg["firewall"]["inbound"] = [{"to": f"{pre}::50", "proto": "icmp", "from": "wan"}]
    cfg.pop("_primary")
    return cfg


def build_rig1(macs):
    """rig-1, main profile: the vip-ha pair with HE tunnel 1 (rigcfg.ha_he), LAN 10.50.17.0/24."""
    import rigcfg
    out = []
    for node in ("hosta", "hostb"):
        cfg = relan(rigcfg.ha_he(node, macs), OLD_LAN["rig1"], LAN["rig1"])
        out.append((f"rig1-{node}", node, with_s2s(cfg, "rig1", node)))
    return out


def build_rig2(macs):
    """rig-2, main profile: hostc standalone (rigcfg.base), LAN 10.200.17.0/24."""
    import rigcfg
    cfg = relan(rigcfg.base("hostc", macs), OLD_LAN["rig2"], LAN["rig2"])
    cfg["lan"]["address"] = f"{LAN['rig2']}.1/24"
    return [("rig2-hostc", "hostc", with_s2s(cfg, "rig2", "hostc"))]


def build_sa(macs):
    """rig-sa, profile sa: the shared-ha pair (rigcfg.ha_shared) with HE tunnel 2, LAN 10.100.17.0/24."""
    import rigcfg
    out = []
    for node in ("hosta", "hostb"):
        cfg = rigcfg.ha_shared(node, macs)
        # the lease comes from the fake ISP on sa-isp (ispfix --profile sa, fixture address 10.77.9.164): that is the only DHCP server wan0 may use
        cfg["wan"]["dhcp_servers"] = [SA_ISP_FIXTURE]
        cfg["_primary"] = node == "hosta"
        cfg = relan(cfg, OLD_LAN["sa"], LAN["sa"])
        cfg = he_update(cfg)
        cfg["ha"]["vip"]["lan"] = f"{LAN['sa']}.1/24"
        out.append((f"sa-{node}", node, with_s2s(cfg, "sa", node)))
    return out


# A runtime node name (the rig's own name for the machine) -> (site, the logical name its builder uses, the profile it is built under)
RUNTIME = {"hosta": ("rig1", "hosta", ""), "hostb": ("rig1", "hostb", ""), "hostc": ("rig2", "hostc", ""),
           "sa-a": ("sa", "hosta", "sa"), "sa-b": ("sa", "hostb", "sa")}


def config_for(runtime, macs):
    """The config of one runtime node with its real MACs (the suite calls this on the node, under the profile RUNTIME names)."""
    import rigcfg
    site, logical, _ = RUNTIME[runtime]
    if site == "rig1":
        cfg = relan(rigcfg.ha_he(logical, macs), OLD_LAN["rig1"], LAN["rig1"])
    elif site == "rig2":
        cfg = relan(rigcfg.base(logical, macs), OLD_LAN["rig2"], LAN["rig2"])
        cfg["lan"]["address"] = f"{LAN['rig2']}.1/24"
    else:
        cfg = rigcfg.ha_shared(logical, macs)
        cfg["wan"]["dhcp_servers"] = [SA_ISP_FIXTURE]
        cfg["_primary"] = logical == "hosta"
        cfg = relan(cfg, OLD_LAN["sa"], LAN["sa"])
        cfg = he_update(cfg)
        cfg["ha"]["vip"]["lan"] = f"{LAN['sa']}.1/24"
    return with_s2s(cfg, site, logical)


def dummy_macs(node):
    return {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}


def write_sa(out):
    """Run this script for the sa profile (rigcfg reads DMZ_RIG_PROFILE at import), and return its configs as YAML text."""
    env = dict(os.environ, DMZ_RIG_PROFILE="sa")
    cp = subprocess.run([sys.executable, __file__, "--only", "sa", "--dump"], capture_output=True, text=True, env=env)
    if cp.returncode:
        raise SystemExit(f"sa profile run failed: {cp.stderr[-400:]}")
    return json.loads(cp.stdout)


def generate(only=None):
    import rigcfg
    macs = {}
    result = []
    if only in (None, "main"):
        result += build_rig1(dummy_macs("hosta")) + build_rig2(dummy_macs("hostc"))
    if only == "sa":
        result += build_sa(dummy_macs("hosta"))
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="write the YAML of every config here")
    ap.add_argument("--check", action="store_true", help="validate every config with dmzctl (dummy MACs)")
    ap.add_argument("--dump-one", default=None, metavar="RUNTIME", help="print the config of one runtime node (hosta, hostb, hostc, sa-a, sa-b) as JSON, with --macs")
    ap.add_argument("--macs", default="{}", help="the node's NIC MACs as JSON (ens18: ...)")
    ap.add_argument("--dmzctl", default=None, help="a dmzctl binary to validate with (go build ./cmd/dmzctl)")
    ap.add_argument("--only", choices=["main", "sa"], default=None)
    ap.add_argument("--dump", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.dump_one:
        print(json.dumps(config_for(args.dump_one, json.loads(args.macs))))
        return 0
    if args.dump:
        print(json.dumps([[lbl, node, cfg] for lbl, node, cfg in generate(args.only)], default=str))
        return 0
    import yaml
    configs = generate("main")
    sa_env = write_sa(None)
    configs += [(lbl, node, cfg) for lbl, node, cfg in sa_env]
    bad = 0
    out = args.out or tempfile.mkdtemp(prefix="mesh-")
    os.makedirs(out, exist_ok=True)
    dmzctl = args.dmzctl or os.path.join(HERE, "..", "..", "dmzctl-bin")
    for lbl, node, cfg in configs:
        path = os.path.join(out, f"{lbl}.yml")
        with open(path, "w") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
        if args.check:
            cp = subprocess.run([dmzctl, "-c", path, "validate"], capture_output=True, text=True)
            ok = cp.returncode == 0
            bad += not ok
            print(f"{lbl}: {'ok' if ok else 'FAIL ' + (cp.stdout + cp.stderr)[-500:]}")
        else:
            print(path)
    print(f"{len(configs)} configs in {out}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
