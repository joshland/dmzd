#!/usr/bin/env python3
"""The fake ISP gateway for phase W (docs/ci/TEST-PLAN.md SW, docs/spec/shared-wan.md): what a residential gateway that lets one MAC and one DHCP
address through looks like to an HA pair. Runs on cliw (root, stdlib only; dhcpc.py and coord.py sit next to it).

    ispfix.py setup [--mode fixed|first] [--mac MAC] [--nic ens18] [--lease 600]   build the namespace and start the pieces
    ispfix.py status                                                               one JSON document: counters, locks, DHCP log
    ispfix.py reset-counters                                                       zero the counters, the event list and the DHCP log
    ispfix.py arpwho IP...                                                         who-has from the fixture's side: which MACs answer (JSON)
    ispfix.py selftest                                                             a temporary client on cliw takes the lease (fixed mode)
    ispfix.py teardown                                                             remove everything (also restores ip_forward)

What it builds:
    netns `isp`   macvlan `ispm` on cliw's client-net NIC (own MAC, 100.64.77.1/24): the "ISP side" of the pair's WAN
                  a one-address DHCP server (100.64.77.10, lease N s) bound to ispm: DISCOVER, REQUEST, INIT-REBOOT and renewals are
                  answered for the allowed MAC only (a wrong address gets a NAK, any other MAC is ignored); `--mode first` locks to
                  the first MAC that sends anything concerning the subnet, like a cable modem
    nft           `table netdev isp` on ispm's ingress: per source MAC counters (sets c_*) for DHCP, ARP for 100.64.77.0/24 (gratuitous
                  ones included), IP to or from it, VRRP (proto 112), IPv4 multicast and IPv6; frames of any other MAC that concern the
                  subnet are counted in c_drop and dropped. A raw-socket sniffer in the same process keeps a timeline (ARP kinds,
                  gratuitous ARPs) and does the first-MAC lock.
    forwarding    veth ispv0 (cliw's root namespace, 169.254.77.1) - ispv1 (169.254.77.2): the pair's traffic is forwarded out of the
                  namespace; the root namespace masquerades 100.64.77.0/24 towards the rest of the network (the internet), nothing
                  else. `203.0.113.10` on the namespace's lo carries the test services (coord.py, ports 8081/9000/9002/9001): a LAN
                  client reaches them through the pair's NAT and the service sees the pair's WAN address.
The fixture never touches cliw's own address or default route.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dhcpc  # noqa: E402

NS = "isp"
MV = "ispm"
MV_MAC = "02:77:15:70:00:01"
MASK = "255.255.255.0"
# The fixture's addresses depend on the profile (--profile). cliw (phase W on the main rig): the fixture is cliw's macvlan at 100.64.77.1 (the
# gateway), the lease is 100.64.77.10, the pair's traffic is masqueraded out of the namespace, and the test services sit on 203.0.113.10.
# sa (phase W on the shared-ha rig, run on sa-isp): the lease is 10.77.9.170 and the router is the segment's real gateway, 10.77.9.1; the fixture
# answers from its own address (10.77.9.164) on the second NIC; the real gateway forwards, so there is no NAT and no test service.
PROFILES = {
    "cliw": {"net": "100.64.77.0/24", "gw": "100.64.77.1", "lease": "100.64.77.10", "fix": "100.64.77.1", "svc": "203.0.113.10", "nat": True},
    "sa": {"net": "10.77.9.0/24", "gw": "10.77.9.1", "lease": "10.77.9.170", "fix": "10.77.9.164", "svc": None, "nat": False},
    # isp2 (phase MW, run on rig-sa-isp2 with --nic ens19, the isolated bridge to sa-a's ens21): the second ISP of the multi-WAN block. The lease is
    # masqueraded out of rig-sa-isp2's own default route, so what the WAN reaches the uplink reaches too.
    "isp2": {"net": "100.64.78.0/24", "gw": "100.64.78.1", "lease": "100.64.78.10", "fix": "100.64.78.1", "svc": None, "nat": True},
}
PROFILE = "cliw"
NET = GW = LEASE_IP = FIX = SVC_IP = ""
NAT = True
NET_MASK = 0xFFFFFF00
NET_ADDR = 0


def apply_profile(name):
    """Set the fixture's addresses for the profile (the default is cliw, as before --profile existed)."""
    global PROFILE, NET, NET_ADDR, NET_MASK, GW, LEASE_IP, FIX, SVC_IP, NAT
    p = PROFILES[name]
    PROFILE, NET, GW, LEASE_IP, FIX, SVC_IP, NAT = name, p["net"], p["gw"], p["lease"], p["fix"], p["svc"], p["nat"]
    NET_ADDR = struct.unpack("!I", socket.inet_aton(NET.split("/")[0]))[0] & NET_MASK


apply_profile("cliw")
VETH_ROOT, VETH_NS = "ispv0", "ispv1"
VETH_ROOT_IP, VETH_NS_IP = "169.254.77.1", "169.254.77.2"
STATE_DIR = "/var/lib/dmz-rig/ispfix"
UNIT, UNIT_SVC = "rig-ispfix", "rig-ispfix-svc"
CATS = ("dhcp", "dhcpsrv", "arp", "ip", "vrrp", "mc4", "ip6")          # dhcpsrv: DHCP server replies (udp sport 67) of other servers on the wire, info only
LOCK_KINDS = ("arp", "dhcp", "ip")          # what makes a node "the first MAC seen" in mode first (not VRRP or multicast noise)


def dns_servers():
    try:
        import rigprofile
        return rigprofile.load_net()["client_net"]["dns"]
    except (OSError, KeyError, ValueError):
        return ["172.16.77.11"]


def run(cmd, check=False, timeout=60, **kw):
    cp = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout, **kw)
    if check and cp.returncode:
        raise RuntimeError(f"{cmd}: {cp.stdout}{cp.stderr}".strip())
    return cp.returncode, (cp.stdout + cp.stderr).strip()


def nsrun(cmd, check=False, ns=NS):
    return run(["ip", "netns", "exec", ns, "sh", "-c", cmd], check=check)


# ============================================================ frames
def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def in_net(addr4):
    return (struct.unpack("!I", addr4)[0] & NET_MASK) == NET_ADDR


def classify(frame):
    """(category, kind, source MAC, concerns the subnet) for one Ethernet frame. The categories are the nft sets (CATS) or 'other';
    the order of the tests is the order of the rules in ruleset(), so both count the same frames in the same set."""
    if len(frame) < 14:
        return "other", "short", "", False
    src = mac_str(frame[6:12])
    et = struct.unpack("!H", frame[12:14])[0]
    if et == 0x86DD:
        return "ip6", "ip6", src, False
    if et == 0x0806 and len(frame) >= 42:
        op = struct.unpack("!H", frame[20:22])[0]
        spa, tpa = frame[28:32], frame[38:42]
        if not (in_net(spa) or in_net(tpa)):
            return "other", "arp-other", src, False
        kind = "arp-probe" if spa == b"\0\0\0\0" else "garp" if spa == tpa else "arp-req" if op == 1 else "arp-reply"
        return "arp", kind, src, True
    if et == 0x0800 and len(frame) >= 34:
        ihl = (frame[14] & 15) * 4
        proto, s, d = frame[23], frame[26:30], frame[30:34]
        if proto == 112:
            return "vrrp", "vrrp", src, True
        if proto == 17 and len(frame) >= 14 + ihl + 4:
            sp, dport = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
            if sp == 67 and dport == 68:
                return "dhcpsrv", "dhcpsrv", src, False        # another DHCP server answering a broadcast: not a client talking to the ISP
            if dport in (67, 68):
                return "dhcp", "dhcp", src, True
        if 224 <= d[0] < 240:
            return "mc4", "mc4", src, True                       # before the subnet test: LLMNR/mDNS from 100.64.77.10 is multicast first
        if in_net(s) or in_net(d):
            return "ip", "ip", src, True
    return "other", "other", src, False


# ============================================================ DHCP
class Policy:
    """The one-address DHCP server's decisions, without any socket: handle(request packet) -> (reply bytes or None, destination, log entry)."""

    def __init__(self, mode="fixed", mac=None, ip=None, gw=None, lease=600, dns=(), on_lock=None):
        self.mode, self.ip, self.gw, self.lease, self.dns = mode, ip or LEASE_IP, gw or GW, int(lease), list(dns)
        self.mac = mac.lower() if mac else None
        self.on_lock = on_lock
        self._lock = threading.Lock()

    def lock_first(self, mac):
        """mode first: the first MAC wins. True if mac is (now) the locked one."""
        mac = mac.lower()
        with self._lock:
            if self.mac is None and self.mode == "first":
                self.mac = mac
                if self.on_lock:
                    self.on_lock(mac)
            return self.mac == mac

    def handle(self, req):
        mac, typ = req["chaddr"].lower(), req["type"]
        o = req["options"]
        requested = socket.inet_ntoa(o[50]) if 50 in o and len(o[50]) == 4 else None
        sid = socket.inet_ntoa(o[54]) if 54 in o and len(o[54]) == 4 else None
        ent = {"t": time.time(), "mac": mac, "msg": {1: "DISCOVER", 3: "REQUEST", 4: "DECLINE", 7: "RELEASE", 8: "INFORM"}.get(typ, str(typ)),
               "xid": req["xid"], "ciaddr": req["ciaddr"], "requested": requested, "reply": None}
        if typ == dhcpc.REQUEST:
            ent["variant"] = ("selecting" if sid else "renew" if req["ciaddr"] != "0.0.0.0" else
                              "init-reboot" if requested else "request")
        if typ not in (dhcpc.DISCOVER, dhcpc.REQUEST):
            ent["why"] = "ignored message type"
            return None, None, ent
        if not self.lock_first(mac):
            ent["why"] = f"ignored: {mac} is not the allowed MAC ({self.mac})"
            return None, None, ent
        if typ == dhcpc.DISCOVER:
            ent["reply"] = "OFFER"
            return self.reply(req, dhcpc.OFFER), self.dest(req, dhcpc.OFFER), ent
        if sid and sid != self.gw:
            ent["why"] = f"ignored: addressed to server {sid}"
            return None, None, ent
        want = req["ciaddr"] if ent["variant"] == "renew" else requested
        if want == self.ip:
            ent["reply"] = "ACK"
            return self.reply(req, dhcpc.ACK), self.dest(req, dhcpc.ACK), ent
        ent["reply"], ent["why"] = "NAK", f"wrong address {want}"
        return self.reply(req, dhcpc.NAK), self.dest(req, dhcpc.NAK), ent

    @staticmethod
    def dest(req, typ):
        if typ == dhcpc.NAK or req["ciaddr"] == "0.0.0.0" or req["flags"] & 0x8000:
            return ("255.255.255.255", 68)
        return (req["ciaddr"], 68)

    def reply(self, req, typ):
        opts = bytes([53, 1, typ, 54, 4]) + socket.inet_aton(self.gw)
        if typ == dhcpc.NAK:
            opts += bytes([56, 13]) + b"wrong address"
        else:
            opts += bytes([51, 4]) + struct.pack("!I", self.lease) + bytes([58, 4]) + struct.pack("!I", self.lease // 2) \
                + bytes([59, 4]) + struct.pack("!I", self.lease * 7 // 8) + bytes([1, 4]) + socket.inet_aton(MASK) \
                + bytes([3, 4]) + socket.inet_aton(self.gw)
            if self.dns:
                opts += bytes([6, 4 * len(self.dns)]) + b"".join(socket.inet_aton(d) for d in self.dns)
        opts += b"\xff"
        yi = "0.0.0.0" if typ == dhcpc.NAK else self.ip
        return struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, req["xid"], 0, req["flags"], b"\0" * 4, socket.inet_aton(yi),
                           socket.inet_aton(self.gw), socket.inet_aton(req["giaddr"]),
                           dhcpc.mac_bytes(req["chaddr"]).ljust(16, b"\0"), b"", b"") + dhcpc.MAGIC + opts


# ============================================================ nft
def ruleset():
    sets = "\n".join(f"    set c_{c} {{ type ether_addr; flags dynamic; size 512; counter; }}" for c in CATS + ("drop",))
    add = lambda c: f"meta mark set 1 add @c_{c} {{ ether saddr }} accept"             # noqa: E731
    return f"""table netdev isp {{
    set allowed {{ type ether_addr; }}
{sets}
    chain count {{
        type filter hook ingress device "{MV}" priority -400; policy accept;
        ether type ip6 add @c_ip6 {{ ether saddr }} accept
        ether type arp arp saddr ip {NET} {add('arp')}
        ether type arp arp daddr ip {NET} {add('arp')}
        ip protocol 112 {add('vrrp')}
        ip protocol udp udp sport 67 udp dport 68 add @c_dhcpsrv {{ ether saddr }} accept
        ip protocol udp udp dport {{ 67, 68 }} {add('dhcp')}
        ip daddr 224.0.0.0/4 {add('mc4')}
        ip saddr {NET} {add('ip')}
        ip daddr {NET} {add('ip')}
    }}
    chain guard {{
        type filter hook ingress device "{MV}" priority -300; policy accept;
    }}
}}
"""


GUARD_RULE = "meta mark 1 ether saddr != @allowed add @c_drop { ether saddr } counter drop"


def install_lock(mac):
    """Allow only `mac` from now on (in the namespace the caller runs in)."""
    run(["nft", "add", "element", "netdev", "isp", "allowed", "{", mac, "}"], check=True)
    run(["nft", "add", "rule", "netdev", "isp", "guard"] + GUARD_RULE.split(), check=True)


def parse_nft_counters(doc):
    """`nft -j list ruleset` -> {category: {mac: packets}} from the c_* sets (drop included)."""
    out = {c: {} for c in CATS + ("drop",)}
    for item in doc.get("nftables", []):
        s = item.get("set")
        if not s or not s.get("name", "").startswith("c_"):
            continue
        name = s["name"][2:]
        for e in s.get("elem", []) or []:
            e = e.get("elem", e)
            out.setdefault(name, {})[e["val"].lower()] = e.get("counter", {}).get("packets", 0)
    return out


def parse_nft_allowed(doc):
    for item in doc.get("nftables", []):
        s = item.get("set")
        if s and s.get("name") == "allowed":
            return sorted(str(e).lower() for e in (s.get("elem") or []))
    return []


# ============================================================ the daemon (runs inside the namespace)
class Daemon:
    def __init__(self, state, mode, mac, lease):
        self.state, self.mode = state, mode
        self.sniff = {}                     # kind -> {mac: n}
        self.events = []                    # [t, mac, kind] for everything but plain IP
        self.dhcp = []
        self.started = time.time()
        self.mu = threading.Lock()
        self.policy = Policy(mode, mac, lease=lease, dns=dns_servers(), on_lock=self.locked)
        self.locked_at = None

    def locked(self, mac):
        install_lock(mac)
        self.locked_at = time.time()
        self.note(mac, "lock")
        with open(os.path.join(self.state, "lock.json"), "w") as fh:
            json.dump({"mac": mac, "t": self.locked_at}, fh)

    def note(self, mac, kind):
        with self.mu:
            d = self.sniff.setdefault(kind, {})
            d[mac] = d.get(mac, 0) + 1
            if kind != "ip":
                self.events.append([round(time.time(), 3), mac, kind])
                del self.events[:-2000]

    def sniffer(self):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.bind((MV, 0))
        while True:
            data, info = s.recvfrom(65535)
            if info[2] == socket.PACKET_OUTGOING:
                continue
            cat, kind, src, concerns = classify(data)
            if not concerns and cat not in ("ip6", "dhcpsrv"):
                continue
            self.note(src, kind)
            if self.mode == "first" and self.policy.mac is None and cat in LOCK_KINDS:
                self.policy.lock_first(src)

    def dhcp_server(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, MV.encode() + b"\0")
        s.bind(("0.0.0.0", 67))
        while True:
            data, _ = s.recvfrom(4096)
            try:
                req = dhcpc.parse(data)
            except dhcpc.DhcpError:
                continue
            if req["op"] != 1:
                continue
            rep, dest, ent = self.policy.handle(req)
            with self.mu:
                self.dhcp.append(ent)
                with open(os.path.join(self.state, "dhcp.jsonl"), "a") as fh:
                    fh.write(json.dumps(ent) + "\n")
            if rep:
                try:
                    s.sendto(rep, dest)
                except OSError as ex:
                    print(f"send to {dest}: {ex}", flush=True)

    def ctl(self):
        path = os.path.join(self.state, "ctl.sock")
        if os.path.exists(path):
            os.unlink(path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(8)
        while True:
            c, _ = srv.accept()
            try:
                req = json.loads(c.makefile().readline() or "{}")
                with self.mu:
                    if req.get("op") == "reset":
                        self.sniff, self.events, self.dhcp = {}, [], []
                        rep = {"ok": True}
                    else:
                        rep = {"ok": True, "mode": self.mode, "locked": self.policy.mac, "locked_at": self.locked_at,
                               "sniff": self.sniff, "events": self.events[-300:], "dhcp": self.dhcp, "started": self.started}
                c.sendall((json.dumps(rep) + "\n").encode())
            except (OSError, ValueError):
                pass
            finally:
                c.close()

    def serve(self):
        os.makedirs(self.state, exist_ok=True)
        run(["nft", "-f", "-"], check=True, input=ruleset())
        if self.policy.mac:
            install_lock(self.policy.mac)
            self.locked_at = time.time()
        for fn in (self.sniffer, self.dhcp_server, self.ctl):
            threading.Thread(target=fn, daemon=True).start()
        print(f"ispfix: mode {self.mode}, allowed {self.policy.mac}, lease {LEASE_IP} for {self.policy.lease}s", flush=True)
        while True:
            time.sleep(3600)


def ctl_call(state, req, timeout=5):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(os.path.join(state, "ctl.sock"))
        s.sendall((json.dumps(req) + "\n").encode())
        return json.loads(s.makefile().readline())
    except (OSError, ValueError):
        return None
    finally:
        s.close()


# ============================================================ commands
def pid_file(state, name):
    return os.path.join(state, f"{name}.pid")


def start_unit(a, unit, argv):
    if a.no_systemd:
        os.makedirs(a.state, exist_ok=True)
        log = open(os.path.join(a.state, f"{unit}.log"), "a")
        p = subprocess.Popen(argv, stdout=log, stderr=log, start_new_session=True)
        with open(pid_file(a.state, unit), "w") as fh:
            fh.write(str(p.pid))
    else:
        run(f"systemctl stop {unit}.service 2>/dev/null; systemctl reset-failed {unit}.service 2>/dev/null")
        run(["systemd-run", f"--unit={unit}", "--collect", "--property=Restart=always", "--property=RestartSec=2"] + argv, check=True)


def stop_unit(a, unit):
    if a.no_systemd:
        try:
            with open(pid_file(a.state, unit)) as fh:
                os.kill(int(fh.read()), 15)
        except (OSError, ValueError):
            pass
        return
    run(f"systemctl stop {unit}.service 2>/dev/null; systemctl reset-failed {unit}.service 2>/dev/null")


def cmd_teardown(a, quiet=False):
    for u in (UNIT, UNIT_SVC):
        stop_unit(a, u)
    run(f"ip netns pids {NS} 2>/dev/null | xargs -r kill 2>/dev/null")          # a `--no-systemd` run: kill what is left in the namespace
    run(f"ip netns del {NS} 2>/dev/null; ip link del {VETH_ROOT} 2>/dev/null; ip link del {MV} 2>/dev/null")
    run("nft delete table ip ispfix 2>/dev/null")
    try:
        with open(os.path.join(a.state, "ip_forward")) as fh:
            run(["sysctl", "-qw", f"net.ipv4.ip_forward={fh.read().strip()}"])
        os.unlink(os.path.join(a.state, "ip_forward"))
    except OSError:
        pass
    try:
        with open(os.path.join(a.state, "promisc")) as fh:
            nic, was = fh.read().split()
        if was == "0":
            run(["ip", "link", "set", nic, "promisc", "off"])
        os.unlink(os.path.join(a.state, "promisc"))
    except (OSError, ValueError):
        pass
    for f in ("ctl.sock", "lock.json"):
        try:
            os.unlink(os.path.join(a.state, f))
        except OSError:
            pass
    if not quiet:
        print("ispfix: torn down")
    return 0


def cmd_setup(a):
    mode, mac = a.mode, (a.mac or "").lower() or None
    if mode == "fixed" and not mac:
        print("ispfix: --mode fixed needs --mac", file=sys.stderr)
        return 2
    os.makedirs(a.state, exist_ok=True)
    try:
        with open(os.path.join(a.state, "ip_forward")) as fh:
            was = fh.read().strip()                 # a setup over a running fixture keeps the ORIGINAL value for teardown
    except OSError:
        was = None
    try:
        with open(os.path.join(a.state, "promisc")) as fh:
            pwas = fh.read().split()[1]
    except (OSError, IndexError):
        pwas = "1" if "PROMISC" in run(["ip", "-o", "link", "show", a.nic])[1].split("<")[-1].split(">")[0] else "0"
    cmd_teardown(a, quiet=True)
    with open(os.path.join(a.state, "promisc"), "w") as fh:
        fh.write(f"{a.nic} {pwas}")
    for f in ("dhcp.jsonl", "lock.json"):
        try:
            os.unlink(os.path.join(a.state, f))
        except OSError:
            pass
    with open(os.path.join(a.state, "ip_forward"), "w") as fh:
        fh.write(was or run("sysctl -n net.ipv4.ip_forward")[1].strip() or "0")
    steps = [f"ip netns add {NS}",
             f"ip link add {MV} link {a.nic} address {MV_MAC} type macvlan mode bridge",
             f"ip link set {MV} netns {NS}",
             f"ip -n {NS} link set lo up", f"ip -n {NS} link set {MV} up", f"ip -n {NS} link set {MV} allmulticast on",
             f"ip link set {a.nic} promisc on",                 # the parent must hand multicast (VRRP, LLMNR, mDNS) from the pair to the macvlan
             f"ip -n {NS} addr add {FIX}/24 dev {MV}"]
    if SVC_IP:
        steps.append(f"ip -n {NS} addr add {SVC_IP}/32 dev lo")
    steps.append(f"ip netns exec {NS} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0")
    if NAT:
        steps += [f"ip link add {VETH_ROOT} type veth peer name {VETH_NS}", f"ip link set {VETH_NS} netns {NS}",
                  f"ip addr add {VETH_ROOT_IP}/30 dev {VETH_ROOT}", f"ip link set {VETH_ROOT} up",
                  f"ip -n {NS} addr add {VETH_NS_IP}/30 dev {VETH_NS}", f"ip -n {NS} link set {VETH_NS} up",
                  f"ip -n {NS} route add default via {VETH_ROOT_IP}",
                  f"ip route replace {NET} via {VETH_NS_IP} dev {VETH_ROOT}",
                  "sysctl -qw net.ipv4.ip_forward=1"]
    for s_ in steps:
        rc, out = run(s_)
        if rc:
            print(f"ispfix: {s_}: {out}", file=sys.stderr)
            cmd_teardown(a, quiet=True)
            return 1
    if NAT:
        nat = (f"table ip ispfix {{\n  chain post {{\n    type nat hook postrouting priority srcnat; policy accept;\n"
               f'    ip saddr {NET} oifname != "{VETH_ROOT}" masquerade\n  }}\n}}\n')
        run(["nft", "-f", "-"], check=True, input=nat)
    me = os.path.abspath(__file__)
    start_unit(a, UNIT, ["ip", "netns", "exec", NS, sys.executable, me, "serve", "--state", a.state, "--mode", mode,
                         "--lease", str(a.lease), "--profile", PROFILE] + (["--mac", mac] if mac else []))
    if SVC_IP and not a.no_services:
        start_unit(a, UNIT_SVC, ["ip", "netns", "exec", NS, sys.executable, os.path.join(HERE, "coord.py"), "--no-ctl",
                                 "--bind", SVC_IP, "--name", "isp"])
    for _ in range(40):
        if ctl_call(a.state, {"op": "status"}):
            print(f"ispfix: up, profile {PROFILE}, mode {mode}, allowed {mac}, gateway {GW}, lease {LEASE_IP}, services on {SVC_IP or 'none'}")
            return 0
        time.sleep(0.25)
    print("ispfix: the daemon did not come up", file=sys.stderr)
    return 1


def cmd_status(a):
    doc = {"ts": time.time(), "running": False}
    st = ctl_call(a.state, {"op": "status"})
    if st:
        doc.update(st)
        doc["running"] = True
    rc, out = nsrun("nft -j list ruleset")
    try:
        j = json.loads(out)
        doc["nft"], doc["allowed"] = parse_nft_counters(j), parse_nft_allowed(j)
    except ValueError:
        doc["nft"], doc["allowed"] = None, []
        doc["nft_error"] = out[-300:]
    print(json.dumps(doc))
    return 0


def cmd_reset(a):
    ctl_call(a.state, {"op": "reset"})
    for c in CATS + ("drop",):
        nsrun(f"nft flush set netdev isp c_{c}")
    try:
        open(os.path.join(a.state, "dhcp.jsonl"), "w").close()
    except OSError:
        pass
    print("ispfix: counters reset")
    return 0


class in_ns:
    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.saved = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        fd = os.open(f"/run/netns/{self.name}", os.O_RDONLY)
        os.setns(fd, os.CLONE_NEWNET)
        os.close(fd)

    def __exit__(self, *exc):
        os.setns(self.saved, os.CLONE_NEWNET)
        os.close(self.saved)


def cmd_selftest(a):
    """A temporary client on the same NIC (a sibling macvlan with the allowed MAC) takes the lease and pings the gateway."""
    st = ctl_call(a.state, {"op": "status"})
    if not st or st.get("mode") != "fixed" or not st.get("locked"):
        print(json.dumps({"ok": False, "detail": "the fixture is not running in fixed mode"}))
        return 1
    mac, ns = st["locked"], "ispt"
    detail, ok = "", False
    try:
        run(f"ip netns del {ns} 2>/dev/null")
        run(f"ip netns add {ns}", check=True)
        run(f"ip link add ispt0 link {a.nic} address {mac} type macvlan mode bridge", check=True)
        run(f"ip link set ispt0 netns {ns}", check=True)
        run(f"ip -n {ns} link set lo up; ip -n {ns} link set ispt0 up")
        with in_ns(ns):
            lease = dhcpc.discover_request("ispt0", mac, hostname="selftest", timeout=4)
        nsrun(f"ip addr add {lease.ip}/{lease.prefix} dev ispt0", ns=ns)
        rc, out = nsrun(f"ping -n -c2 -W1 {GW}", ns=ns)
        ok = lease.ip == LEASE_IP and lease.router == [GW] and rc == 0
        detail = f"lease {lease.ip}/{lease.prefix} router {lease.router} dns {lease.dns} time {lease.lease_time}s, ping gateway rc={rc}"
    except Exception as ex:                      # noqa: BLE001
        detail = f"{type(ex).__name__}: {ex}"
    finally:
        run(f"ip netns del {ns} 2>/dev/null")
    cmd_reset(argparse.Namespace(state=a.state))
    print(json.dumps({"ok": ok, "detail": detail}))
    return 0 if ok else 1


PROBE_SPA = {"lan": "192.168.17.250"}      # unused sender addresses (a probe with sender 0.0.0.0 is only answered for
                                                                    # addresses of the receiving interface itself, which hides exactly the flux we look for)


def probe_spa(ip):
    if in_net(socket.inet_aton(ip)):
        return GW
    if ip.startswith("192.168."):
        return PROBE_SPA["lan"]
    return ip.rsplit(".", 1)[0] + ".249"      # an unused address of the target's own /24 (the rig's client net: 10.77.5.x or the profile's)


def arp_who(targets, tries=3, wait=1.2):
    """{ip: sorted MACs that answered a who-has} from the fixture's namespace (the same wire as the nodes' physical NICs): a node must answer for its
    own address with its own MAC only, for the shared WAN address with the shared MAC only, and for its LAN addresses not at all. Raw sockets:
    nothing is added to the kernel's neighbour table of the namespace, and the sender addresses are unused ones."""
    with in_ns(NS):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        s.bind((MV, 0))
        s.settimeout(0.1)
    me = bytes(int(x, 16) for x in MV_MAC.split(":"))
    got = {ip: set() for ip in targets}
    try:
        for i in range(tries):
            for ip in targets:
                pkt = (b"\xff" * 6 + me + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + me + socket.inet_aton(probe_spa(ip))
                       + b"\0" * 6 + socket.inet_aton(ip))
                s.send(pkt)
            end = time.time() + (wait if i == tries - 1 else 0.3)
            while time.time() < end:
                try:
                    data = s.recv(2048)
                except socket.timeout:
                    continue
                if len(data) < 42 or struct.unpack("!H", data[20:22])[0] != 2:
                    continue
                spa = socket.inet_ntoa(data[28:32])
                if spa in got and data[:6] == me:
                    got[spa].add(mac_str(data[6:12]))
    finally:
        s.close()
    return {ip: sorted(v) for ip, v in got.items()}


def cmd_arpwho(a):
    res = arp_who(a.ips)
    run(f"ip -n {NS} neigh flush dev {MV} 2>/dev/null")
    print(json.dumps(res))
    return 0


def cmd_serve(a):
    return Daemon(a.state, a.mode, a.mac, a.lease).serve()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["setup", "status", "reset-counters", "selftest", "teardown", "serve", "arpwho"])
    ap.add_argument("ips", nargs="*", help="arpwho: the addresses to ask for")
    ap.add_argument("--profile", choices=sorted(PROFILES), default="cliw", help="cliw (the main rig, 100.64.77.x), sa (the shared-ha rig, the lease 10.77.9.170) or isp2 (phase MW, 100.64.78.x)")
    ap.add_argument("--mode", choices=["fixed", "first"], default="fixed")
    ap.add_argument("--mac")
    ap.add_argument("--nic", default="ens18")
    ap.add_argument("--lease", type=int, default=600)
    ap.add_argument("--state", default=STATE_DIR)
    ap.add_argument("--no-systemd", action="store_true", help="start the pieces as plain background processes (the namespace lab)")
    ap.add_argument("--no-services", action="store_true", help="do not start the test services on 203.0.113.10")
    a = ap.parse_args()
    apply_profile(a.profile)
    if os.geteuid() != 0:
        print("ispfix: must run as root", file=sys.stderr)
        return 2
    return {"setup": cmd_setup, "status": cmd_status, "reset-counters": cmd_reset, "selftest": cmd_selftest,
            "teardown": cmd_teardown, "serve": cmd_serve, "arpwho": cmd_arpwho}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
