#!/usr/bin/env python3
"""Gateway configs for the rig suite, generated from examples/rig/*.yml. Stdlib plus PyYAML.

    base(node, macs)        one firewall alone (hosta, hostb or hostc), static WAN, rig NIC names
    ha(node, macs)          hosta (primary) / hostb (secondary) with the WAN VIP .170 and the LAN VIP .254
    ha_shared(node, macs)   the same pair with one shared WAN MAC and one DHCP address (phase W, docs/spec/shared-wan.md)
    ha_ll(node, macs)       phase W's pair in link-local HA mode (phase L, Q-HA-9)
    n_pair(node, macs, shared)  the pair (vip-ha, or shared-ha) with the v2 features of phase N; n_single(node, macs): the same on one node
    vpn(cfg, node, ...)     adds the road-warrior tunnel (and, for hosta/hostc, the site-to-site one)

`macs` is {"ens18": mac, "ens19": mac, "ens20": mac}, read from the node at run time. NICs keep their ens
names on the rig (ens18 is also the management path, so no rename).

    python3 tests/rig/rigcfg.py --check     validate every generated config (what the unit test does)
"""
import copy
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import suitelib as L  # noqa: E402

PLACEHOLDER = {"hosta": ("02:00:00:aa:00:18", "02:00:00:aa:00:19"),
               "hostc": ("02:00:00:cc:00:18", "02:00:00:cc:00:19")}
LAN = {"hosta": "192.168.17", "hostb": "192.168.17", "hostc": "192.168.88"}
WAN_PORT = 51820
S2S_PORT = 51821
CLIENT_NAME = "client1"
RESERVED_MAC = "02:00:00:cc:00:01"
# Phase V: the VLAN-aware NICs (a trunk for VLANs 10 and 20 only, rig.json network "vlantrunk"). isonet1 (ens19) stays untagged.
VLAN_NIC = {"hosta": "ens21", "hostb": "ens21", "cli1": "ens20", "hostc": "ens19", "cli2": "ens19"}      # rig-2 (phase U): ens19 itself is the trunk


def coordinator(profile, role="cliw"):
    """The ens18 address of a profile's coordinator (the profile data's own: network.json roles), or None when the profile has no such node."""
    import rigprofile
    try:
        return rigprofile.load_net(profile)["nodes"][role]["ens18"].split("/")[0]
    except KeyError:
        return None


def time_servers(node=None):
    """R-TIME-15 (Q-TIME-1): the rig's time sources are its coordinators, never the internet. Read from the profiles' network.json, nothing hard-coded:
    rig-1 (hosta, hostb, cli1; the main profile's cliw) lists cliw, then clic (rig-2's coordinator, on the same client net); rig-2 (hostc, cli2) lists clic,
    then cliw; rig-sa (profile sa) lists sa-isp only (its client net has no other coordinator). tests/rig/TIME says which."""
    import rigprofile
    if rigprofile.PROFILE == "sa":
        return [coordinator("sa")]
    cliw, clic = coordinator(""), coordinator("single", "clic")
    out = [clic, cliw] if node in ("hostc", "cli2") else [cliw, clic]
    return [a for a in out if a]


def with_time(cfg, node=None):
    """A schema 2 document gets `time.servers` (the rig never uses the pool and Cloudflare defaults); a schema 1 one renders no time service (R-TIME-1) and is left alone."""
    if cfg.get("schema_version") == 2:
        cfg["time"] = {"servers": time_servers(node)}
    return cfg


# Log shipping on the firewall nodes (owner, 2026-12-11: the rigs move from Alloy to dmzd's own Vector, R-LOG-15). A node listed here gets
# `logging.ship.loki` in every schema 2 document the suites apply, so dmzd installs and runs Vector itself; Alloy (tools/alloy-add.sh) keeps
# running beside it until the two streams agree, and stays on the clients and coordinators, which run no dmzd. `job="dmzd-vector"` keeps the two
# streams apart in Loki; `host` is the runner label, as Alloy's is. hosta first; the rest after a day side by side.
SHIP_NODES = {"hosta"}
SHIP_LOKI = os.environ.get("DMZ_RIG_LOKI", "http://10.77.1.250:3100")


def with_ship(cfg, node):
    """cfg with `logging.ship.loki` when node ships through dmzd's Vector (SHIP_NODES) and the document is schema 2; any other is returned as it is."""
    if node not in SHIP_NODES or cfg.get("schema_version") != 2 or cfg.get("logging"):
        return cfg
    import rignames
    cfg = copy.deepcopy(cfg)
    cfg["logging"] = {"ship": {"loki": {"url": SHIP_LOKI, "buffer_mb": 256,
                                        "labels": {"rig": "dmz", "host": rignames.runner_label(node), "role": "dut", "job": "dmzd-vector"}}}}
    return cfg


def _load(example):
    with open(os.path.join(ROOT, "examples", "rig", f"gateway-{example}.yml")) as fh:
        return yaml.safe_load(fh)


def base(node, macs):
    """The standalone DUT config: the example for the node's isonet, with its real MACs and NIC names."""
    cfg = _load("hostc" if node == "hostc" else "hosta")
    wan_ph, lan_ph = PLACEHOLDER["hostc" if node == "hostc" else "hosta"]
    cfg["hostname"] = f"rig-{node}"
    cfg["wan"]["match"] = {"mac": macs["ens18"]}
    cfg["lan"]["match"] = {"mac": macs["ens19"]}
    cfg["wan"]["name"], cfg["lan"]["name"] = "ens18", "ens19"
    cfg["wan"]["address"] = L.NET["nodes"][node]["ens18"]
    cfg["lan"]["dns"] = {"enabled": True, "query_log": True, "query_log_retain": "1d"}     # I5 reads the history
    return with_time(cfg, node)       # every other document of this module starts from base(): one place sets the time sources


def vlan(node, macs, vid=20, bridge=False):
    """Phase V: the LAN is VLAN `vid` on the LAN NIC (docs/spec/network.md). The NIC is declared in links:, the VLAN sits on it, lan: names the VLAN.
    With bridge, the NIC is the only member of a VLAN-filtering bridge `br0` and the VLAN sits on the bridge."""
    cfg = base(node, macs)
    net = f"10.{vid}.0"
    nic = VLAN_NIC[node]
    cfg["links"] = [{"name": nic, "kind": "ethernet", "match": {"mac": macs[nic]}, "mtu": 1500}]     # owner 2026-11-13: MTU 1500 max
    if bridge:
        cfg["links"] += [{"name": "br0", "kind": "bridge", "stp": False, "vlan_filtering": True,
                          "members": [{"link": nic, "vlans": [vid]}]},
                         {"name": f"v{vid}", "kind": "vlan", "parent": "br0", "id": vid}]
    else:
        cfg["links"].append({"name": f"v{vid}", "kind": "vlan", "parent": nic, "id": vid})
    dns = cfg["lan"]["dns"]
    cfg["lan"] = {"link": f"v{vid}", "mode": "flat", "address": f"{net}.1/24", "domain": f"vlan{vid}.test",
                  "dhcp": {"enabled": True, "range": f"{net}.100 - {net}.199", "lease_time": 600,
                           "reservations": [{"hostname": CLIENT_NAME, "mac": RESERVED_MAC, "ip": f"{net}.50"}]},
                  "dns": dns}
    cfg["firewall"] = {k: v for k, v in cfg["firewall"].items() if k not in ("port_forwards", "snat")}
    return cfg


def zones(node, macs):
    """Phase V, last scenario (docs/spec/config.md): two LAN zones on VLANs 20 and 10 over the LAN NIC. office has DHCP (the reservation), DNS and
    ssh to the box; guest has DHCP only, uses the WAN's DNS, may ping the box, and may not reach office."""
    cfg = vlan(node, macs, 20)
    cfg["links"].append({"name": "v10", "kind": "vlan", "parent": VLAN_NIC[node], "id": 10})
    office = cfg["lan"]
    office["name"] = "office"
    cfg["lan"] = [office,
                  {"name": "guest", "link": "v10", "address": "10.10.0.1/24", "to_local": ["dhcp", "icmp"],
                   "dhcp": {"enabled": True, "range": "10.10.0.100 - 10.10.0.199", "lease_time": 1800},
                   "dns": {"enabled": False}}]
    cfg["firewall"]["zones"] = [{"from": "office", "to": "guest", "action": "allow"},
                                {"from": "guest", "to": "office", "action": "deny"}]
    return cfg


def ipv6(node, macs):
    """Phase V, IPv6 scenario (docs/spec/ipv6.md): the zones config plus a static ULA WAN address with cliw as the v6 next hop, a routed
    ULA /64 on the office zone (router advertisements, DNS over v6), and one ICMP pinhole to fd00:20::50."""
    cfg = zones(node, macs)
    cfg["wan"]["ipv6"] = {"mode": "static", "address": V6_WAN, "gateway": V6_GW}
    cfg["lan"][0]["ipv6"] = {"prefix": V6_LAN, "ra": True, "dns": "auto"}
    cfg["firewall"]["inbound"] = [{"to": V6_PINHOLE, "proto": "icmp", "from": "wan"}]
    return cfg


def tunnel6(node, macs):
    """Phase V, 6in4 scenario (docs/spec/ipv6.md): the zones config with a 6in4 tunnel to cliw (the broker's server end), documentation-prefix
    addresses, an update block that points at the stub on cliw, and the office zone's /64 routed through the tunnel."""
    cfg = zones(node, macs)
    cfg["wan"]["ipv6"] = {"mode": "tunnel", "tunnel": {
        "type": "he", "server_ipv4": T6_SERVER, "client_ipv6": T6_CLIENT, "server_ipv6": T6_SERVER6, "mtu": 1480,
        "update": {"tunnel_id": T6_ID, "username": T6_USER, "password_file": T6_SECRET_FILE, "url": T6_URL}}}
    cfg["lan"][0]["ipv6"] = {"prefix": T6_LAN, "ra": True, "dns": "auto"}
    cfg["firewall"]["inbound"] = [{"to": T6_PINHOLE, "proto": "icmp", "from": "wan"}]
    return cfg


T6_SERVER = L.ip_of("cliw")                 # the tunnel's server end is cliw
T6_CLIENT = "2001:db8:6:1::2/64"
T6_SERVER6 = "2001:db8:6:1::1"
T6_LAN = "2001:db8:6:2::/64"
T6_PINHOLE = "2001:db8:6:2::50"
T6_NOHOLE = "2001:db8:6:2::beef"
T6_TARGET = "2001:db8:6:ffff::1"            # an "internet" address behind the broker (on cliw's lo)
T6_ID, T6_USER, T6_KEY = "777", "rigtest", "rig-update-key"
T6_SECRET_FILE = "/etc/dmz/he/update.secret"
T6_URL = f"https://{L.ip_of('cliw')}:8099/nic/update"


V6_WAN = "fd00:77::160/64"      # hosta; the client net has no IPv6 of its own, so the rig uses a ULA /64 between hosta and cliw
V6_GW = "fd00:77::165"          # cliw
V6_LAN = "fd00:20::/64"
V6_PINHOLE = "fd00:20::50"
V6_NOHOLE = "fd00:20::beef"


def ha6(node, macs):
    """Phase B, IPv6 scenario (docs/spec/ipv6.md): the HA pair with a 6in4 tunnel to cliw (the broker's server end, which points at the
    WAN VIP) and a routed /64 on the LAN. The tunnel's local address is the shared WAN address, the LAN gateway is the shared ::1, and the
    nodes have their own ::2 (hosta) and ::3 (hostb)."""
    primary = node == "hosta"
    cfg = ha(node, macs)
    cfg["wan"]["ipv6"] = {"mode": "tunnel", "tunnel": {
        "type": "6in4", "server_ipv4": T6_SERVER, "client_ipv6": T6_CLIENT, "server_ipv6": T6_SERVER6, "mtu": 1480,
        "update": {"tunnel_id": T6_ID, "username": T6_USER, "password_file": T6_SECRET_FILE, "url": T6_URL}}}
    cfg["lan"]["ipv6"] = {"prefix": T6_LAN, "address": f"2001:db8:6:2::{2 if primary else 3}/64", "ra": True, "dns": "auto"}
    cfg["ha"]["vip"]["lan6"] = "2001:db8:6:2::1/64"
    return cfg


def ha_he(node, macs):
    """Phase B, opt-in `he: on`: the HA pair with the REAL Hurricane Electric tunnel (tests/rig/he.json). The perimeter maps protocol 41 to the WAN VIP,
    which is the tunnel's local address, so whichever node holds the VIP ends the tunnel. The routed /64 is on the LAN: nodes ::2 and ::3, the shared
    gateway ::1; one ICMP pinhole to ::50 for the hold window."""
    primary = node == "hosta"
    cfg = ha(node, macs)
    h = HE
    pre = h["routed_64"].split("/")[0].rstrip(":")
    cfg["wan"]["ipv6"] = {"mode": "tunnel", "tunnel": {"type": "he", "server_ipv4": h["server_ipv4"], "client_ipv6": h["client_ipv6"],
                                                        "server_ipv6": h["server_ipv6"], "mtu": 1480}}
    cfg["lan"]["ipv6"] = {"prefix": h["routed_64"], "address": f"{pre}::{2 if primary else 3}/64", "ra": True, "dns": "auto"}
    cfg["ha"]["vip"]["lan6"] = f"{pre}::1/64"
    cfg["firewall"]["inbound"] = [{"to": he_host(), "proto": "icmp", "from": "wan"}]
    return cfg


def he(node, macs):
    """Phase V, `.he` scenario: the real Hurricane Electric tunnel of the test network (tests/rig/he.json) on the plain VLAN config. The
    perimeter firewall maps the registered client address 203.0.113.200 and IP protocol 41 to the WAN VIP (10.77.5.170, the address HA will
    share), so the tunnel's local address is that VIP, put on the WAN as an extra address for this test: whichever node holds the VIP
    terminates the tunnel and the perimeter never changes. No update block is needed (the registered address does not change). The routed
    /64 goes on the office LAN."""
    cfg = vlan(node, macs, 20)
    h = HE
    vip = h["endpoint_ipv4_private"]
    cfg["wan"]["secondary"] = [f"{vip}/{cfg['wan']['address'].split('/')[1]}"]
    cfg["wan"]["ipv6"] = {"mode": "tunnel", "tunnel": {"type": "he", "server_ipv4": h["server_ipv4"], "client_ipv6": h["client_ipv6"],
                                                        "server_ipv6": h["server_ipv6"], "local_ipv4": vip, "mtu": 1480}}
    cfg["lan"]["ipv6"] = {"prefix": h["routed_64"], "ra": True, "dns": "auto"}
    # one ICMP pinhole to a fixed address on cli1, for the hold window: someone outside pings it and the rule's counter proves the delivery
    cfg["firewall"]["inbound"] = [{"to": he_host(), "proto": "icmp", "from": "wan"}]
    return cfg


def he_host(n="50"):
    """A fixed address in the routed /64 that cli1 carries (`::50` has the pinhole, `::beef` has none)."""
    return HE["routed_64"].split("/")[0].rstrip(":") + "::" + n


with open(os.path.join(HERE, "he.json")) as _fh:
    import json as _json
    HE = _json.load(_fh)
# he.json holds documentation addresses only. The real tunnel of the test network comes from the Forgejo variable DMZ_RIG_HE (a JSON
# object with the same keys) or the file /var/lib/dmz-rig/secrets/he.json, so the owner's public address and prefixes are not in the repository.
import hesecrets as _hes
HE.update(_hes.load_values_soft("DMZ_RIG_HE", "he.json"))   # the Forgejo variable first, then /var/lib/dmz-rig/secrets/he.json (hesecrets.py)


def ha(node, macs):
    """hosta = primary, hostb = secondary; the clients use the LAN VIP as their gateway."""
    primary = node == "hosta"
    cfg = base(node, macs)
    cfg["schema_version"] = 2  # Q-HA-23, R-HA-32: HA is refused in schema 1
    cfg["lan"]["address"] = f"192.168.17.{2 if primary else 3}/24"
    cfg["wan"]["gateway"] = L.GATEWAY
    cfg["ha"] = {
        "enabled": True,
        "role": "primary" if primary else "secondary",
        "interface": {"match": {"mac": macs["ens20"]}, "name": "ens20",
                      "address": L.NET["nodes"][node]["ens20"]},
        "peer": L.ip_of("hostb" if primary else "hosta", "ens20"),
        "vip": {"wan": f"{L.VIP_WAN}/24", "lan": "192.168.17.1/24"},
        "vrid": 17,
        "auth_pass_file": "/etc/dmz/ha/vrrp.secret",
        "sync_key_file": "/etc/dmz/ha/sync.key",   # Q-HA-27: every schema 2 pair names the key; the suites write the file before the apply
        "preempt": True,
    }
    return cfg


SHARED_MAC = "02:dd:7a:00:11:99"        # the MAC the ISP gateway sees (locally administered); phase W
TAKEBACK = {"mode": "delay", "delay": 60, "max": 2, "period": 3600}
ISP_GW = "100.64.77.1"                  # the fake ISP gateway (ispfix.py), the only DHCP server wan0 may listen to
SYNC_KEY_FILE = "/etc/dmz/ha/sync.key"  # the guard's HMAC key (>= 32 bytes, 0600, the same on both nodes): the suite writes it before the apply
SYNC_KEY = "rig-ha-sync-key-0123456789abcdef0123456789abcdef"
WITNESS_KEY = "rig-ha-witness-key-0123456789abcdef0123456789abcdef"   # the lease witness's own key (ha-lease contract 9.7), never the sync key
WITNESS = "192.168.17.50"               # cli1's reserved address, a LAN host that is always there in phase W


UNDERLAY_ROUTES = ["10.77.0.0/16", "172.16.77.0/24"]


def ha_shared(node, macs, takeback=None, witness=False):
    """Phase W (docs/spec/shared-wan.md): the HA pair with ONE WAN MAC and ONE DHCP address behind a residential gateway (the fake ISP, ispfix.py).
    The WAN is the shared macvlan `wan0` (it exists only on the active node); the physical NIC keeps the name `ens18` (ha.wan.underlay_name),
    so the runner, the rig scripts and the rollback still find it, and keeps its rig address and default route (underlay_address and
    underlay_gateway are lab-only keys: on the rig the claim proven is "the ISP gateway saw one MAC and one address", not "the wire
    carried one MAC"). No WAN VIP, no gateway (the lease brings it), peer_lan is the other node's own LAN address.
    takeback: the ha.takeback mapping (default TAKEBACK: delay 60 s, max 2 per hour); witness: add ha.witness (cli1's address)."""
    cfg = ha(node, macs)
    wan = cfg["wan"]
    wan["name"], wan["address"] = "wan0", "dhcp"
    wan.pop("gateway", None)
    wan["dhcp_servers"] = [ISP_GW]                  # dhcpcd's whitelist: the rig's own client-net DHCP server also answers wan0's broadcast, ignore it
    ha_ = cfg["ha"]
    ha_["vip"] = {"lan": "192.168.17.1/24"}
    ha_.pop("preempt", None)                    # with a shared WAN keepalived is nopreempt: the guard decides who is active
    ha_["wan"] = {"shared": True, "mac": SHARED_MAC, "underlay_name": "ens18",
                  "underlay_address": L.NET["nodes"][node]["ens18"], "underlay_gateway": L.GATEWAY,
                  # CI (10.77.0.156), Loki (10.77.1.250) and the DNS servers stay on the underlay: with only the default route they
                  # followed wan0 through the fake ISP, and cliw's cleanup (fixture teardown) cut hosta off before its own cleanup (run 101)
                  "underlay_routes": UNDERLAY_ROUTES}
    ha_["sync_key_file"] = SYNC_KEY_FILE
    ha_["peer_lan"] = "192.168.17.3" if node == "hosta" else "192.168.17.2"
    ha_["takeback"] = dict(takeback if takeback is not None else TAKEBACK)
    if witness:
        ha_["witness"] = WITNESS
    return cfg


def ha_ll(node, macs, takeback=None):
    """Phase L (Q-HA-9): phase W's shared-ha pair in link-local mode (schema v2, every pair is link-local, Q-HA-26). The HA link ens20 and the LAN ens19 carry
    the signed link-local heartbeat; ha.interface.address and ha.peer stay (keepalived's v4 transport). No ha.peer_key: the pin is made by `dmzctl ha pair`."""
    cfg = {"schema_version": 2, **ha_shared(node, macs, takeback=takeback)}
    cfg["ha"]["link"] = {"kind": "dedicated", "heartbeat_interfaces": ["ens19"]}
    return cfg

# ------------------------------------------------------------------ phase N (docs/ci/RIG-CAMPAIGN-2026-11.md): schema v2 features on the pair and on the single
N_STATIC_NAME, N_STATIC_ADDR = "n3static.iso1.test", "192.0.2.93"      # R-DNSN-2: a static override (dns.overrides.hosts)
N_FWD_PORT = 8090                                                       # R-NAT-1: forward tcp/8090 -> the client's :80, only from N_FWD_FROM
N_FWD_FROM = ["10.77.5.165/32"]                                         # cliw on the client net (the main rig); the refused source is a spare address of cliw
N_STATIC_PORT = 5060                                                    # R-NAT-3 (Q-FW-10): a udp/tcp source port the SNAT keeps
N_ROUTE_TO = "172.30.99.0/24"                                           # R-RT-1: a network behind the LAN client (cli1 / cli2 carry 172.30.99.1 on lo)
N_ROUTE_HOST = "172.30.99.1"
N_RES = {"hosta": "192.168.17.50", "hostb": "192.168.17.50", "hostc": "192.168.88.50"}


def n_features(cfg, node, kind):
    """The schema v2 content of phase N on top of a node config. kind: vip (rig-1 pair), shared (rig-sa pair), single (hostc).
    R-DNSN-1..6 (register_leases, advertise_peer, a static override), R-NAT-1..3 (from, to, static_ports), R-RT-1 (a route)."""
    cfg["schema_version"] = 2
    res = N_RES[node]
    lan = cfg["lan"]
    lan["dns"] = dict(lan.get("dns") or {}, enabled=True, register_leases=True)
    if kind != "single":
        lan["dns"]["advertise_peer"] = True                              # R-DNSN-6: needs ha.peer_lan (ha_shared sets it; the vip pair gets it here)
        cfg["ha"].setdefault("peer_lan", "192.168.17.3" if node == "hosta" else "192.168.17.2")
    cfg["dns"] = {"overrides": {"hosts": [{"name": N_STATIC_NAME, "address": N_STATIC_ADDR}]}}
    fw = cfg["firewall"]
    fw["port_forwards"] = list(fw.get("port_forwards") or []) + [
        {"proto": "tcp", "port": N_FWD_PORT, "to": res, "to_port": 80, "from": list(N_FWD_FROM)}]
    snat = []
    if kind == "vip":
        snat.append({"from": res, "to": f"{L.COORD_HOST}/32", "wan_ip": L.VIP_WAN})                  # the pair's egress to cliw is pinned to the VIP
    elif kind == "single":
        wan_net = cfg["wan"]["address"].split("/")[1]
        cfg["wan"]["secondary"] = [f"{L.SPARES[0]}/{wan_net}"]
        snat.append({"from": res, "to": f"{L.COORD_HOST}/32", "wan_ip": L.SPARES[0]})
    if kind != "shared":                                                 # shared-ha has one DHCP address: no wan_ip to pin to
        snat.append({"from": res, "wan_ip": L.VIP_WAN if kind == "vip" else L.SPARES[0], "static_ports": True, "ports": [N_STATIC_PORT]})
    fw["snat"] = snat
    cfg["routes"] = [{"to": N_ROUTE_TO, "via": res, "name": "n7net"}]
    return cfg


def n_pair(node, macs, shared=False):
    """Phase N's pair: vip-ha (rig-1, `ha`) or shared-ha (rig-sa, `ha_shared` with manual takeback as phase L), with the v2 features."""
    cfg = ha_shared(node, macs, takeback={"mode": "manual"}) if shared else ha(node, macs)
    return n_features(cfg, node, "shared" if shared else "vip")


# ------------------------------------------------------------------ phase K (docs/ci/TESTING.md "DHCP/DNS storm"): a LAN big enough for thousands of leases
K_LEASE_TIME = 180                                  # seconds: short enough that the leases a storm leaves behind expire inside the run (R-VAL-208: at least 60)
K_RANGE = "192.168.18.1 - 192.168.31.250"           # 3579 addresses of 192.168.16.0/20; the nodes (.17.2, .17.3), the VIP (.17.1) and the reservation (.17.50) are outside it
K_PREFIX = 20
K_RELAYS = 100                                      # fictional remote subnets 10.200.1.0/24 .. 10.200.100.0/24 of the relayed storm (K9, Q-DHCP-2); dhcpstorm.py's relay n is 10.200.n.1
K_RELAY_VIA = "192.168.17.50"                       # cli1's reserved LAN address: the relays (dhcp-helper, or the emulation) run on cli1, so the box reaches every giaddr through it (R-DHCP-11)


def k_relay_subnets(count=K_RELAYS, via=K_RELAY_VIA):
    """lan.dhcp.relay_subnets (R-DHCP-10) for relays 1..count: the subnet 10.200.n.0/24, giaddr 10.200.n.1 = the default gateway, a pool of .10 to .250 (241 leases
    per relay, 20 clients per relay in K9), and the route back to the subnet through `via`, the host the relays run on."""
    return [{"subnet": f"10.200.{n}.0/24", "range": f"10.200.{n}.10 - 10.200.{n}.250", "via": via} for n in range(1, count + 1)]


def k_pair(node, macs, shared=False, lease_time=K_LEASE_TIME):
    """Phase K's pair (vip-ha, or shared-ha with manual takeback as phase N): the same addresses as phase N but the LAN is 192.168.16.0/20 with a 3579-address
    pool and a short lease time, lease names registered in DNS (R-DNSN-1, schema 2), and the fictional relay subnets of K9 (R-DHCP-10). Nothing else of phase N (no forwards, no routes of its own, no static name)."""
    cfg = ha_shared(node, macs, takeback={"mode": "manual"}) if shared else ha(node, macs)
    cfg["schema_version"] = 2
    lan = cfg["lan"]
    lan["address"] = f"192.168.17.{2 if node == 'hosta' else 3}/{K_PREFIX}"
    cfg["ha"]["vip"]["lan"] = f"192.168.17.1/{K_PREFIX}"
    lan["dhcp"] = dict(lan["dhcp"], range=K_RANGE, lease_time=lease_time)
    lan["dns"] = dict(lan.get("dns") or {}, enabled=True, register_leases=True)
    lan["dhcp"]["relay_subnets"] = k_relay_subnets()                       # K9: the relayed storm (Q-DHCP-2, R-DHCP-10)
    return cfg


def n_single(node, macs):
    """Phase N on the single (hostc, rig-2)."""
    return n_features(base(node, macs), node, "single")


# ------------------------------------------------------------------ phase I (docs/ci/TESTING.md "Phase I"): features proven so far only by unit, netns and local-bed tests
I_PORT = 8765                                        # R-FW-41: the extra tcp port on the LAN interfaces
I_LISTEN_PORT = 8443                                 # dmzd's API port (R-API-8: the `api` service opens it on the LAN)


def i_pair(node, macs, shared=False):
    """Phase I's baseline: the pair (vip-ha, or shared-ha with manual takeback as phases K and N), schema 2, and the `api` service on the LAN so a LAN client can reach
    `dmzd serve --listen <own LAN address>:8443` (R-API-8; the pair CA block, I2, and the token and sync blocks, I4). Nothing else of phase N or K."""
    cfg = ha_shared(node, macs, takeback={"mode": "manual"}) if shared else ha(node, macs)
    cfg["schema_version"] = 2
    fw = cfg["firewall"]
    fw["lan_to_local"] = list(fw.get("lan_to_local") or ["ssh", "dhcp", "dns", "icmp"])
    if "api" not in fw["lan_to_local"]:
        fw["lan_to_local"].append("api")
    return cfg


def i_local_ports(cfg, port=I_PORT):
    """I5 (R-FW-41): one extra tcp port on the firewall's own LAN interfaces."""
    cfg["firewall"]["local_ports"] = [{"proto": "tcp", "port": port, "comment": "rig phase I"}]
    return cfg


def i_lldp(cfg, wan_advertise=False):
    """I6 (R-LINK-14): LLDP received and advertised on every NIC the top-level default reaches (never the WAN's advertise); `wan_advertise` adds the WAN's own key (AL-LINK-1)."""
    cfg["lldp"] = {"enabled": True, "advertise": True}
    if wan_advertise:
        cfg["wan"]["lldp"] = {"advertise": True}
    return cfg


BGP_ASN = 65001            # the DUT's AS in the BGP phase (the core is 65100, tests/rig/bgpfix.py)
BGP_PERMITTED = ("10.200.1.0/24", "10.200.2.0/24")


def bgp(node, macs, permitted=BGP_PERMITTED, default_originate=True, neighbor_asn=65100, scale=False):
    """The single-node BGP phase (Y): hostc with `routing.bgp` towards the fixture's core router on its LAN (core_address .31 of the LAN prefix). The import filter
    accepts only `permitted` (a filter whose default is reject, R-RTG-5), so 10.200.9.0/24 is refused; `scale` accepts the whole 10.224.0.0/12 for B9."""
    cfg = base(node, macs)
    rules = [{"match": p, "action": "accept"} for p in permitted]
    if scale:
        rules.append({"match": "10.224.0.0/12", "or_longer": True, "action": "accept"})
    lan = cfg["lan"]["address"].split("/")[0]
    core = ".".join(lan.split(".")[:3]) + ".31"
    cfg["routing"] = {"router_id": lan,
                      "bgp": {"enabled": True, "asn": BGP_ASN,
                              "neighbors": [{"name": "core", "address": core, "asn": neighbor_asn, "source": cfg["lan"]["name"], "import": "bgp-in",
                                             "redistribute": ["connected"], **({"default_originate": True} if default_originate else {})}]},
                      "filters": [{"name": "bgp-in", "rules": rules}]}
    cfg["lan"]["remote_networks"] = list(BGP_PERMITTED)   # R-NAT-7: the far networks reach the WAN through the BGP default (the field shape)
    if scale:   # run 1777: the zone's remote_networks bound what the neighbor may announce (R-RTG-16), and 1000 prefixes is the default limit (R-RTG-13)
        cfg["lan"]["remote_networks"].append("10.224.0.0/12")
        cfg["routing"]["bgp"]["neighbors"][0]["max_prefixes"] = 3000
    return cfg


def bgp_ha(node, macs, permitted=BGP_PERMITTED, default_originate=True):
    """The vip-ha pair of the BGP phase (H): rigcfg.ha with `routing.bgp` towards the fixture's core router on the LAN (.31 of 192.168.17.0/24). Both nodes speak BGP
    (R-RTG-8: the standby is less preferred, its role file says so); each node's session uses its own LAN address as the source."""
    cfg = ha(node, macs)
    lan = cfg["lan"]["address"].split("/")[0]
    core = ".".join(lan.split(".")[:3]) + ".31"
    cfg["routing"] = {"router_id": lan,
                      "bgp": {"enabled": True, "asn": BGP_ASN,
                              "neighbors": [{"name": "core", "address": core, "asn": 65100, "source": cfg["lan"]["name"], "import": "bgp-in",
                                             "redistribute": ["connected"], **({"default_originate": True} if default_originate else {})}]},
                      "filters": [{"name": "bgp-in", "rules": [{"match": p, "action": "accept"} for p in permitted]}]}
    cfg["lan"]["remote_networks"] = list(BGP_PERMITTED)   # R-NAT-7: the far networks reach the WAN through the BGP default (the field shape)
    return cfg


def bgp_ha_shared(node, macs, permitted=BGP_PERMITTED):
    """Phase H on rig SA: the shared-WAN pair (rigcfg.ha_shared, manual takeback as phase L) with the same `routing.bgp` as bgp_ha. The first field site is a shared-ha
    pair with internal BGP; the BGP session runs over the LAN, so the shared WAN is only the other half of the failover."""
    cfg = ha_shared(node, macs, takeback={"mode": "manual"})
    cfg["routing"] = bgp_ha(node, macs, permitted)["routing"]
    cfg["lan"]["remote_networks"] = list(BGP_PERMITTED)
    return cfg


def bgp_ha_multi(node, macs, n=4):
    """The vip-ha pair with `routing.bgp` towards n peers on the LAN (tests/rig/bgpmulti.py, the routing-DMZ phase O): one neighbor and one import filter per peer, each filter
    accepting only that peer's own far network, so a peer that announces another peer's network (its `leak`) is refused. Both nodes peer with all n; each node's sessions use
    its own LAN address as the source (R-RTG-8 gives the standby the longer path on every session)."""
    import bgpmulti
    cfg = ha(node, macs)
    lan = cfg["lan"]["address"].split("/")[0]
    net = ".".join(lan.split(".")[:3]) + ".0/24"
    ps = bgpmulti.peers(net, n)
    cfg["routing"] = {"router_id": lan,
                      "bgp": {"enabled": True, "asn": BGP_ASN,
                              "neighbors": [{"name": p["name"], "address": p["addr"], "asn": p["asn"], "source": cfg["lan"]["name"], "import": f"bgp-in-{p['name']}",
                                             "redistribute": ["connected"], "default_originate": True} for p in ps]},
                      "filters": [{"name": f"bgp-in-{p['name']}", "rules": [{"match": p["far_net"], "action": "accept"}]} for p in ps]}
    cfg["lan"]["remote_networks"] = [p["far_net"] for p in ps]   # R-NAT-7: each far network reaches the WAN through its peer's BGP default (the field shape)
    return cfg


def single(node, macs):
    """The single-node lane (DMZ_RIG_PROFILE=single, phase T): hostc with the management API open on the LAN (R-API-8: `api` in lan_to_local, the listener is
    `dmzd serve --listen 192.168.88.1:8443`) and lease names registered in DNS (S-8, R-DNSN-12)."""
    cfg = base(node, macs)
    cfg["firewall"]["lan_to_local"] = list(cfg["firewall"]["lan_to_local"]) + ["api"]
    cfg["lan"]["dns"]["register_leases"] = True
    return cfg


MW_UPLINK = "ens21"                                  # phase MW: the uplink NIC on sa-a, on the isolated bridge to rig-sa-isp2 (docs/ci/RIG-NETWORK.md)


def mw_single(node, macs):
    """Phase MW (R-MWAN-9, Q-RT-3): sa-a alone as a firewall with two WANs. The WAN stays ens18 (static, the segment's gateway; also the runner's
    path, so the WAN is made silent, never cut), the uplink is ens21 with a DHCP lease from rig-sa-isp2's fixture (ispfix.py --profile isp2).
    Both checks probe their gateway only, so the rig can silence one member by dropping its own probes (as V30 does)."""
    cfg = base(node, macs)
    cfg["wan"]["gateway"] = L.GATEWAY
    cfg["wan"]["check"] = {"targets": ["gateway"]}
    cfg["uplinks"] = [{"name": MW_UPLINK, "match": {"mac": macs[MW_UPLINK]}, "address": "dhcp",
                       "check": {"targets": ["gateway"], "interval": "1s", "down_after": "3s", "up_after": "10s"}}]
    return cfg


def vpn(cfg, node, rw_pubkeys=(), s2s=None, endpoint=None):
    """Add the road-warrior tunnel `wgr0` (peers get enrolled at run time) and optionally a site tunnel.
    endpoint: the host clients dial (default the node's own WAN address; an HA pair gives the WAN VIP, R-VPN-14)."""
    cfg = copy.deepcopy(cfg)
    lan = LAN[node]
    cfg["vpn"] = {"remote": {"transit": "10.99.255.0/30", "tunnels": [{
        "name": "wgr0",
        "listen_port": WAN_PORT,
        "address": "10.99.0.1/24",
        "endpoint": f"{endpoint or L.ip_of(node)}:{WAN_PORT}",
        "dns": [f"{lan}.1"],
        "client_isolation": True,
        "policy": {"default": "deny", "rules": [
            {"action": "permit", "to": "lan", "proto": "tcp", "ports": [22, 80]},
            {"action": "permit", "to": "lan", "proto": "icmp"},
        ]},
        "peers": [{"name": n, "ip": f"10.99.0.{i + 2}", "public_key": k} for i, (n, k) in enumerate(rw_pubkeys)],
    }]}}
    if s2s:
        cfg["vpn"]["s2s"] = s2s
    return cfg


def xrig(node, macs):
    """Phase X (cross-rig): the sa pair (hosta, hostb: HA with the WAN VIP, phase B's config) or hostc (standalone), each with the road-warrior
    tunnel `wgr0`; the pair's clients dial the WAN VIP. The site tunnels are added at run time (`dmzctl vpn site add`), as in phase C."""
    if node == "hostc":
        return vpn(base(node, macs), node)
    cfg = vpn(ha(node, macs), node, endpoint=L.VIP_WAN)
    # Q-HA-6 (dmzd only, schema v2): the pair's site peers are held by the VRRP master only, or the partner follows the backup's address (run 35)
    return {"schema_version": 2, **cfg}


IPSEC_PSK = "/etc/dmz/ipsec/ip.psk"      # the pre-shared key of phase IP's tunnel: the suite writes the same file (mode 0600) on all three firewalls before the apply


def ipsec(node, macs):
    """Phase IP (cross-rig IPsec, R-IPSEC-20): phase X's configs plus an IPsec site-to-site tunnel `ip` between the pair (local: vip, the WAN VIP the peer dials,
    R-IPSEC-15) and hostc (local: node, R-IPSEC-8). Same policy as the WireGuard site of phase X (tcp/80 and 9000 and icmp to the LAN; tcp/22 stays denied), so
    the same probes judge both transports, and tcp/5201 for the iperf3 of IP.PERF (run 1513: denied, 0 Mbit/s)."""
    cfg = xrig(node, macs)
    pair = node != "hostc"
    rules = [{"action": "permit", "to": "lan", "proto": "tcp", "ports": [80, 5201, 9000]}, {"action": "permit", "to": "lan", "proto": "icmp"}]
    cfg["ipsec"] = {"tunnels": [{
        "name": "ip",
        "peer": L.ip_of("hostc") if pair else L.VIP_WAN,
        "local": "vip" if pair else "node",
        "auth": {"psk_file": IPSEC_PSK},
        "local_networks": [f"{LAN[node]}.0/24"],
        "peer_networks": [f"{LAN['hostc' if pair else 'hosta']}.0/24"],
        "inbound": {"default": "deny", "rules": [{("from" if k == "to" else k): v for k, v in r.items()} for r in rules]},
        "outbound": {"default": "deny", "rules": copy.deepcopy(rules)},
        "unique": "replace",      # R-IPSEC-27: a duplicate after a race is removed
    }]}
    if not pair:
        # R-IPSEC-26 (Q-VPN-5 C): the pair initiates (its new MASTER starts the tunnel at once after a failover), hostc answers: one IKE SA
        cfg["ipsec"]["tunnels"][0]["initiate"] = False
    return cfg


def all_configs():
    """(label, node, cfg) for every config the suite can generate, with dummy MACs: for validation only."""
    macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20", "ens21": "02:aa:00:00:00:21"}
    out = []
    for n in ("hosta", "hostb", "hostc"):
        out.append((f"base-{n}", n, base(n, macs)))
    for n in ("hosta", "hostb"):
        out.append((f"ha-{n}", n, ha(n, macs)))
    for n in ("hosta", "hostb"):
        out.append((f"ha-shared-{n}", n, ha_shared(n, macs)))
        out.append((f"ha-ll-{n}", n, ha_ll(n, macs, takeback={"mode": "manual"})))
        out.append((f"ha-shared-manual-{n}", n, ha_shared(n, macs, takeback={"mode": "manual"}, witness=True)))
        out.append((f"ha-shared-window-{n}", n, ha_shared(n, macs, takeback={"mode": "window", "window": "03:00-04:00"})))
    for n in ("hosta", "hostb"):
        out.append((f"n-vip-{n}", n, n_pair(n, macs)))
        out.append((f"n-shared-{n}", n, n_pair(n, macs, shared=True)))
    for n in ("hosta", "hostb"):
        out.append((f"k-vip-{n}", n, k_pair(n, macs)))
        out.append((f"k-shared-{n}", n, k_pair(n, macs, shared=True)))
    for n in ("hosta", "hostb"):
        out.append((f"i-vip-{n}", n, i_pair(n, macs)))
        out.append((f"i-shared-{n}", n, i_pair(n, macs, shared=True)))
        out.append((f"i-vip-ports-{n}", n, i_local_ports(i_pair(n, macs))))
        out.append((f"i-vip-lldp-{n}", n, i_lldp(i_pair(n, macs), wan_advertise=True)))
        out.append((f"i-shared-lldp-{n}", n, i_lldp(i_pair(n, macs, shared=True))))
    out.append(("n-single-hostc", "hostc", n_single("hostc", macs)))
    out.append(("single-hostc", "hostc", single("hostc", macs)))
    out.append(("mw-hosta", "hosta", mw_single("hosta", macs)))          # phase MW: the WAN and one uplink (R-MWAN-1)
    out.append(("vlan-hosta", "hosta", vlan("hosta", macs)))
    out.append(("vlan-hostc", "hostc", vlan("hostc", macs)))
    out.append(("vlan-bridge-hosta", "hosta", vlan("hosta", macs, bridge=True)))
    out.append(("zones-hosta", "hosta", zones("hosta", macs)))
    out.append(("ipv6-hosta", "hosta", ipv6("hosta", macs)))
    out.append(("6in4-hosta", "hosta", tunnel6("hosta", macs)))
    for n in ("hosta", "hostb"):
        out.append((f"ha6-{n}", n, ha6(n, macs)))
    out.append(("he-hosta", "hosta", he("hosta", macs)))
    for n in ("hosta", "hostb"):
        out.append((f"ha-he-{n}", n, ha_he(n, macs)))
    for n in ("hosta", "hostb", "hostc"):
        out.append((f"xrig-{n}", n, xrig(n, macs)))
        out.append((f"ipsec-{n}", n, ipsec(n, macs)))
    key = "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="
    for n in ("hosta", "hostc"):
        out.append((f"vpn-{n}", n, vpn(base(n, macs), n, rw_pubkeys=[("cli", key)])))
    return out


def main():
    import subprocess
    import tempfile
    bad = 0
    for label, node, cfg in all_configs():
        cfg = with_ship(cfg, node)  # what DUT.apply hands the node (R-LOG-15)
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
        cp = subprocess.run(L.dmzctl_argv_unstaged(ROOT) + ["-c", fh.name, "validate"],
                            capture_output=True, text=True)
        os.unlink(fh.name)
        print(f"{label}: {'ok' if cp.returncode == 0 else 'FAIL ' + (cp.stdout + cp.stderr)[-400:]}")
        bad += cp.returncode != 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
