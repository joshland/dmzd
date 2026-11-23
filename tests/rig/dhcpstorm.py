#!/usr/bin/env python3
"""A DHCPv4 storm generator for the rig (phase K, docs/ci/TESTING.md "DHCP/DNS storm"). Stdlib only, needs root.

Hundreds or thousands of distinct clients (serialized MACs and host names) run a full DISCOVER/OFFER/REQUEST/ACK against one server, as fast as
`--rate` and `--concurrency` allow, from ONE process with ONE event loop (no thread or socket per client). The report: leases a second, offers lost,
NAKs, the time to the last ACK, the latency percentiles of a DORA, duplicate addresses.

    python3 tests/rig/dhcpstorm.py --iface ens19 --count 2000 --rate 500                       local broadcast storm on the LAN NIC
    python3 tests/rig/dhcpstorm.py --iface ens19 --mode relay-emu  --server 192.168.17.1 --relays 100 --count 2000
    python3 tests/rig/dhcpstorm.py --iface ens19 --mode relay-real --server 192.168.17.1 --relays 100 --count 2000 --netns lan
    python3 tests/rig/dhcpstorm.py --iface ens19 --mode relay-net  --relays 100 --netns lan --server 192.168.17.1     (set up the relay topology)
    python3 tests/rig/dhcpstorm.py --iface ens19 --mode relay-net-down --relays 100 --netns lan

The interface is mandatory and a default-route interface (the management path of a rig node) is refused unless `--allow-default-route-iface`.

Modes
  broadcast   DISCOVER and REQUEST are broadcast on --iface (replies are read raw, so the NIC needs no address, as dhcpc.py). Works against any DUT.
  relay-emu   the pure-Python relay emulation: unicast to --server:67 from relay addresses 10.200.N.1 (source set with IP_PKTINFO, giaddr = that address,
              option 82 circuit-id `rNNN`). The DUT must route 10.200.0.0/16 back to this host and this host must own it (`relay-net` adds a local route).
  relay-real  the real dhcp-helper (Simon Kelley's relay, Arch `extra/dhcp-helper`): `relay-net` builds one veth pair per fictional remote subnet
              (relay side `rlNNN` with 10.200.N.1/24, client side `rcNNN`), starts `dhcp-helper -s SERVER -i rl001 -i rl002 ...`; the storm broadcasts on
              the client sides and dhcp-helper sets giaddr, as a real relay does. Why both: the emulation needs nothing installed and sends
              thousands of relayed requests a second from one socket; the real one proves the packets of a real relay (giaddr from the receiving interface,
              replies forwarded back to the client side) and costs one veth pair per subnet.
Kea answers a relayed giaddr only with a matching subnet4: dmzd cannot render one yet (decision record Q-DHCP-2), so phase K skips the relayed modes.

Serialized names: client i has MAC `<mac-prefix>:HH:MM:LL` (i in 24 bits) and host name `<prefix>NNNNN` (storm00001); relay n is `rNNN`, 10.200.n.1/24.
"""
import argparse
import collections
import contextlib
import json
import math
import os
import random
import select
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dhcpc  # noqa: E402  (constants, parse, mac_bytes)

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = dhcpc.DISCOVER, dhcpc.OFFER, dhcpc.REQUEST, dhcpc.DECLINE, dhcpc.ACK, dhcpc.NAK, dhcpc.RELEASE
MAGIC = dhcpc.MAGIC
IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)
MAX_RELAYS = 250                    # 10.200.1.0/24 .. 10.200.250.0/24
DEFAULT_MAC_PREFIX = "02:00:5a"     # locally administered; 3 bytes are the client index
DEFAULT_PREFIX = "storm"

NEW, DISC, REQ, BOUND, FAILED, RELEASED = "new", "discover", "request", "bound", "failed", "released"


# ------------------------------------------------------------------ names (pure)
def mac_for(i, prefix=DEFAULT_MAC_PREFIX):
    """The MAC of client i (0 <= i < 2**24): `<prefix>:HH:MM:LL`."""
    if not 0 <= i < 1 << 24:
        raise ValueError("client index out of range")
    return f"{prefix}:{i >> 16 & 255:02x}:{i >> 8 & 255:02x}:{i & 255:02x}"


def hostname_for(i, prefix=DEFAULT_PREFIX, width=5):
    """storm00001 for client 1: serialized, a single DNS label."""
    return f"{prefix}{i:0{width}d}"


def relay_name(n):
    return f"r{n:03d}"


def relay_giaddr(n):
    """Relay n (1..MAX_RELAYS) sits at 10.200.n.1 on the subnet 10.200.n.0/24."""
    if not 1 <= n <= MAX_RELAYS:
        raise ValueError(f"relay number must be 1..{MAX_RELAYS}")
    return f"10.200.{n}.1"


def relay_subnet(n):
    return f"10.200.{n}.0/24"


def relay_of(i, relays):
    """Clients are spread round-robin over relays 1..relays; None with no relays."""
    return (i % relays) + 1 if relays else None


def option82(circuit):
    """Relay agent information (RFC 3046): sub-option 1 circuit-id, sub-option 2 remote-id (both the relay's name)."""
    c = circuit.encode()
    inner = bytes([1, len(c)]) + c + bytes([2, len(c)]) + c
    return bytes([82, len(inner)]) + inner


# ------------------------------------------------------------------ packets (pure)
def build(msgtype, xid, mac, hostname=None, requested=None, server=None, ciaddr="0.0.0.0", giaddr="0.0.0.0", broadcast=True, circuit=None, secs=0,
          params=(1, 3, 6, 15, 28, 51, 58, 59)):
    """A BOOTREQUEST. Like dhcpc.build plus giaddr and option 82 (relayed requests carry both)."""
    opts = bytes([53, 1, msgtype])
    if requested:
        opts += bytes([50, 4]) + socket.inet_aton(requested)
    if server:
        opts += bytes([54, 4]) + socket.inet_aton(server)
    if hostname:
        h = hostname.encode()
        opts += bytes([12, len(h)]) + h
    if msgtype in (DISCOVER, REQUEST):
        opts += bytes([55, len(params)]) + bytes(params)
    if circuit:
        opts += option82(circuit)
    opts += b"\xff"
    hops = 1 if giaddr != "0.0.0.0" else 0
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, hops, xid, secs, 0x8000 if broadcast else 0,
                      socket.inet_aton(ciaddr), b"\0" * 4, b"\0" * 4, socket.inet_aton(giaddr),
                      dhcpc.mac_bytes(mac).ljust(16, b"\0"), b"", b"")
    return pkt + MAGIC + opts


def udp_payload_from_frame(frame, dport):
    """The UDP payload of an Ethernet/IPv4/UDP frame whose destination port is `dport`, else None."""
    if len(frame) < 14 + 20 + 8 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 15) * 4
    if frame[14 + 9] != 17 or len(frame) < 14 + ihl + 8:
        return None
    _sport, dp = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
    return frame[14 + ihl + 8:] if dp == dport else None


def default_iface(route_text):
    """The interface of the default route in /proc/net/route text, or None."""
    for ln in route_text.splitlines()[1:]:
        f = ln.split()
        if len(f) > 3 and f[1] == "00000000" and int(f[3], 16) & 2:
            return f[0]
    return None


def percentile(sorted_values, q):
    """Nearest-rank percentile of an ascending list (q in 0..1); None when empty."""
    if not sorted_values:
        return None
    return sorted_values[min(len(sorted_values) - 1, max(0, math.ceil(q * len(sorted_values)) - 1))]


def summarize(values):
    v = sorted(values)
    r = lambda x: None if x is None else round(x * 1000, 1)  # noqa: E731
    return {"n": len(v), "p50_ms": r(percentile(v, 0.5)), "p95_ms": r(percentile(v, 0.95)), "p99_ms": r(percentile(v, 0.99)), "max_ms": r(v[-1] if v else None)}


# ------------------------------------------------------------------ the clients
class Client:
    __slots__ = ("idx", "mac", "hostname", "relay", "iface", "xid", "state", "tries", "naks", "t_start", "t_sent", "t_offer", "t_ack", "ip", "server",
                 "lease_time", "reason", "attempts")

    def __init__(self, idx, mac, hostname, relay=None, iface=None):
        self.idx, self.mac, self.hostname, self.relay, self.iface = idx, mac, hostname, relay, iface
        self.xid = 0
        self.state = NEW
        self.tries = self.naks = self.attempts = 0
        self.t_start = self.t_sent = self.t_offer = self.t_ack = None
        self.ip = self.server = self.reason = None
        self.lease_time = None


def make_clients(count, start=1, prefix=DEFAULT_PREFIX, mac_prefix=DEFAULT_MAC_PREFIX, relays=0, iface_fmt=None):
    """`count` clients numbered start..start+count-1. With relays, client i belongs to relay (i % relays)+1; iface_fmt (for example `rc{n:03d}`) names the
    interface a relayed client broadcasts on (relay-real)."""
    out = []
    for i in range(start, start + count):
        r = relay_of(i, relays)
        out.append(Client(i, mac_for(i, mac_prefix), hostname_for(i, prefix), r, iface_fmt.format(n=r) if (iface_fmt and r) else None))
    return out


class Storm:
    """The event loop. `tr` is a transport with send(client, pkt), recv(wait) -> [raw DHCP payloads] and release(client, pkt); tests use a fake one.
    A client is retransmitted after `timeout` s (same xid) up to `retries` times; a NAK restarts the DORA with a new xid, counted in `attempts`."""

    def __init__(self, tr, clients, rate=500.0, concurrency=500, timeout=2.0, retries=3, max_seconds=300.0, clock=time.monotonic, build_kw=None):
        self.tr, self.clients = tr, clients
        self.rate, self.concurrency, self.timeout, self.retries, self.max_seconds = rate, concurrency, timeout, retries, max_seconds
        self.clock = clock
        self.build_kw = build_kw or {}
        self.by_xid = {}
        self.salt = random.getrandbits(32)
        self.n = 0
        self.discover_sent = self.request_sent = 0
        self.offers = self.acks = self.naks = self.stray = 0
        self.offers_lost = self.requests_lost = 0
        self.t0 = self.t_first_ack = self.t_last_ack = None

    # -- packets
    def _pkt(self, c, kind):
        kw = dict(self.build_kw)
        relayed = kw.pop("giaddr", False)
        if relayed and c.relay:
            kw["giaddr"] = relay_giaddr(c.relay)
            kw["circuit"] = relay_name(c.relay)
            kw["broadcast"] = False
        if kind == DISCOVER:
            return build(DISCOVER, c.xid, c.mac, c.hostname, **kw)
        return build(REQUEST, c.xid, c.mac, c.hostname, requested=c.ip, server=c.server, **kw)

    def _new_xid(self, c):
        if c.xid:
            self.by_xid.pop(c.xid, None)
        self.n += 1
        c.xid = (self.salt + self.n) & 0xFFFFFFFF
        self.by_xid[c.xid] = c

    def _discover(self, c, now):
        self._new_xid(c)
        c.state, c.t_sent, c.tries = DISC, now, 0
        c.attempts += 1
        self.discover_sent += 1
        self.tr.send(c, self._pkt(c, DISCOVER))

    def _start(self, c, now):
        c.t_start = now
        self._discover(c, now)

    # -- replies
    def _on_packet(self, raw, now):
        try:
            p = dhcpc.parse(raw)
        except dhcpc.DhcpError:
            return
        c = self.by_xid.get(p["xid"])
        if p["op"] != 2 or c is None or p["chaddr"].lower() != c.mac:
            self.stray += 1
            return
        t = p["type"]
        if t == OFFER and c.state == DISC:
            self.offers += 1
            c.t_offer = now
            c.ip = p["yiaddr"]
            o = p["options"]
            c.server = socket.inet_ntoa(o[54]) if 54 in o else p["siaddr"]
            c.state, c.t_sent, c.tries = REQ, now, 0
            self.request_sent += 1
            self.tr.send(c, self._pkt(c, REQUEST))
        elif t == ACK and c.state == REQ:
            self.acks += 1
            c.t_ack, c.state, c.ip = now, BOUND, p["yiaddr"]
            o = p["options"]
            c.lease_time = struct.unpack("!I", o[51])[0] if 51 in o else None
            self.t_first_ack = self.t_first_ack or now
            self.t_last_ack = now
            self.by_xid.pop(c.xid, None)
            self._inflight.discard(c)
        elif t == NAK and c.state == REQ:
            self.naks += 1
            c.naks += 1
            if c.naks > self.retries:
                self._fail(c, "NAK")
            else:
                self._discover(c, now)

    def _fail(self, c, why):
        c.state, c.reason = FAILED, why
        self.by_xid.pop(c.xid, None)
        self._inflight.discard(c)

    def _expire(self, now):
        for c in list(self._inflight):
            if now - c.t_sent < self.timeout:
                continue
            if c.state == DISC:
                self.offers_lost += 1
            else:
                self.requests_lost += 1
            c.tries += 1
            if c.tries > self.retries:
                self._fail(c, "no offer" if c.state == DISC else "no ack")
                continue
            c.t_sent = now
            if c.state == DISC:
                self.discover_sent += 1
                self.tr.send(c, self._pkt(c, DISCOVER))
            else:
                self.request_sent += 1
                self.tr.send(c, self._pkt(c, REQUEST))

    # -- the loop
    def run(self):
        pending = collections.deque(self.clients)
        self._inflight = set()
        self.t0 = self.clock()
        launched = 0
        while pending or self._inflight:
            now = self.clock()
            allowed = int((now - self.t0) * self.rate) + 1 if self.rate else len(self.clients)
            while pending and len(self._inflight) < self.concurrency and launched < allowed:
                c = pending.popleft()
                self._inflight.add(c)
                self._start(c, now)
                launched += 1
            wait = 0.002 if (pending or self._inflight) else 0
            for raw in self.tr.recv(wait):
                self._on_packet(raw, self.clock())
            self._expire(self.clock())
            if self.clock() - self.t0 > self.max_seconds:
                for c in list(self._inflight) + list(pending):
                    self._fail(c, "storm time limit")
                break
        return self.result()

    def release_all(self, which=None, rate=None, sleep=time.sleep):
        """DHCPRELEASE for every bound client (unicast to its server), or only those for which which(client) is true; returns how many were sent.
        `rate` (messages per second) paces them: an unpaced burst of 1188 overran Kea's receive buffer and only 77 were processed (K7, run 354)."""
        n = 0
        for c in self.clients:
            if c.state != BOUND or (which and not which(c)):
                continue
            self.n += 1
            kw = dict(self.build_kw)
            relayed = kw.pop("giaddr", False)
            kw.update(ciaddr=c.ip, server=c.server, broadcast=False)
            if relayed and c.relay:
                kw.update(giaddr=relay_giaddr(c.relay), circuit=relay_name(c.relay))
            self.tr.release(c, build(RELEASE, (self.salt + self.n) & 0xFFFFFFFF, c.mac, **kw))
            c.state = RELEASED
            n += 1
            if rate:
                sleep(1.0 / rate)
        return n

    # -- results
    def result(self):
        done = [c for c in self.clients if c.t_ack is not None]
        ips = collections.Counter(c.ip for c in done)
        dup = sum(v - 1 for v in ips.values() if v > 1)
        dup_who = {ip: sorted(f"{c.hostname}/{c.mac}@{c.server}" for c in done if c.ip == ip) for ip, v in ips.items() if v > 1}   # @server: who ACKed it (one server = Kea's allocator, two = both nodes answered)
        span = (self.t_last_ack - self.t0) if self.t_last_ack else None
        sent_span = (self.t_last_ack - self.t_first_ack) if self.t_last_ack and self.t_first_ack and self.t_last_ack > self.t_first_ack else None
        fails = collections.Counter(c.reason for c in self.clients if c.state == FAILED)
        return {
            "clients": len(self.clients), "acked": len(done), "failed": sum(fails.values()), "fail_reasons": dict(fails),
            "discover_sent": self.discover_sent, "request_sent": self.request_sent, "offers": self.offers, "offers_lost": self.offers_lost,
            "requests_lost": self.requests_lost, "naks": self.naks, "stray_replies": self.stray, "duplicate_addresses": dup, "duplicate_who": dict(list(dup_who.items())[:6]),
            "seconds_to_last_ack": None if span is None else round(span, 3),
            "leases_per_sec": None if not span else round(len(done) / span, 1),
            "leases_per_sec_ack_window": None if not sent_span else round(len(done) / sent_span, 1),
            "dora_latency": summarize([c.t_ack - c.t_start for c in done]),
            "offer_latency": summarize([c.t_offer - c.t_start for c in done if c.t_offer]),
            "relays": len({c.relay for c in self.clients if c.relay}),
        }


def lease_table(clients):
    """The bound clients as plain rows: what the DNS checks of phase K compare against."""
    return [{"idx": c.idx, "mac": c.mac, "hostname": c.hostname, "ip": c.ip, "relay": c.relay, "lease_time": c.lease_time}
            for c in clients if c.state in (BOUND, RELEASED) and c.ip]


def report(res):
    r = res
    lines = [f"clients {r['clients']}: {r['acked']} leases, {r['failed']} failed {r['fail_reasons'] or ''}".rstrip(),
             f"leases/s {r['leases_per_sec']} (whole run), {r['leases_per_sec_ack_window']} (first to last ACK); time to the last ACK {r['seconds_to_last_ack']} s",
             f"discovers sent {r['discover_sent']}, offers {r['offers']}, offers lost {r['offers_lost']}, requests sent {r['request_sent']}, requests lost {r['requests_lost']}, NAKs {r['naks']}",
             f"DORA latency {r['dora_latency']}", f"offer latency {r['offer_latency']}",
             f"duplicate addresses {r['duplicate_addresses']}, stray replies {r['stray_replies']}"]
    return "\n".join(lines)


# ------------------------------------------------------------------ transports (need root; not unit tested)
def _rcvbuf(s, size=32 << 20):
    for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
        with contextlib.suppress(OSError):
            s.setsockopt(socket.SOL_SOCKET, opt, size)
            return


def _udp(ifname=None, port=68, freebind=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if freebind:
        s.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)
    if ifname:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode() + b"\0")
    s.bind(("0.0.0.0", port))
    s.setblocking(False)
    return s


class RawRx:
    """Ethernet frames, picking out UDP port 68 (the NIC needs no address). ifname None = every interface of the namespace (relay-real)."""

    def __init__(self, ifname=None):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        if ifname:
            self.s.bind((ifname, 0x0800))
        _rcvbuf(self.s)
        self.s.setblocking(False)

    def read(self, wait):
        out = []
        r, _, _ = select.select([self.s], [], [], wait)
        while r:
            try:
                frame = self.s.recv(65535)
            except (BlockingIOError, InterruptedError):
                break
            p = udp_payload_from_frame(frame, 68)
            if p:
                out.append(p)
            if len(out) >= 2048:
                break
            r, _, _ = select.select([self.s], [], [], 0)
        return out

    def close(self):
        self.s.close()


def ip_checksum(hdr):
    """The RFC 1071 checksum of an IPv4 header (checksum field zero)."""
    tot = sum(struct.unpack("!%dH" % (len(hdr) // 2), hdr))
    while tot >> 16:
        tot = (tot & 0xFFFF) + (tot >> 16)
    return ~tot & 0xFFFF


def client_frame(mac, payload):
    """An Ethernet frame carrying a client's DHCP broadcast the way a real client sends it: IP source 0.0.0.0, destination 255.255.255.255, udp 68 -> 67 (the udp
    checksum 0 is allowed). A kernel udp socket would pick a local address as source, which a relay on the same host ignores or the kernel drops (K9)."""
    udp = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0x10, 20 + len(udp), 0, 0, 64, 17, 0, b"\0\0\0\0", b"\xff\xff\xff\xff")
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    return b"\xff\xff\xff\xff\xff\xff" + bytes.fromhex(mac.replace(":", "")) + b"\x08\x00" + ip + udp


class BroadcastTransport:
    """Mode broadcast, and relay-real (iface_per_client: each client broadcasts on its own relay's client-side interface)."""

    def __init__(self, ifname, per_client_iface=False):
        self.ifname, self.per = ifname, per_client_iface
        self.tx = {}
        self.raws = {}
        self.rx = RawRx(None if per_client_iface else ifname)

    def _sock(self, c):
        name = c.iface if (self.per and c.iface) else self.ifname
        if name not in self.tx:
            self.tx[name] = _udp(name)
        return self.tx[name]

    def _send(self, s, pkt, addr):
        while True:
            try:
                return s.sendto(pkt, addr)
            except BlockingIOError:
                select.select([], [s], [], 0.05)

    def send(self, c, pkt):
        if self.per and c.iface:
            # relay-real: a raw frame from 0.0.0.0 on the client's own relay interface, as a real client sends it
            raw = self.raws.get(c.iface)
            if raw is None:
                raw = self.raws[c.iface] = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                raw.bind((c.iface, 0))
            raw.send(client_frame(c.mac, pkt))
            return
        self._send(self._sock(c), pkt, ("255.255.255.255", 67))

    def release(self, c, pkt):
        """Unicast to the server: from the storm interface, or (relay-real: the client sides have no address) from whatever the routing table picks."""
        if self.per:
            self.rel = getattr(self, "rel", None) or _udp(None)
            self._send(self.rel, pkt, (c.server, 67))
        else:
            self._send(self._sock(c), pkt, (c.server, 67))

    def recv(self, wait):
        return self.rx.read(wait)

    def close(self):
        for s in list(self.tx.values()) + list(self.raws.values()) + ([self.rel] if getattr(self, "rel", None) else []):
            s.close()
        self.rx.close()


class RelayEmuTransport:
    """Mode relay-emu: unicast to the server from the relay's own address (IP_PKTINFO + IP_FREEBIND), replies come to <giaddr>:67 (a local route makes them ours)."""

    def __init__(self, ifname, server):
        self.server = server
        self.s = _udp(ifname, port=67, freebind=True)
        _rcvbuf(self.s)

    def _send(self, c, pkt, dst):
        src = relay_giaddr(c.relay)
        cm = [(socket.IPPROTO_IP, socket.IP_PKTINFO, struct.pack("i4s4s", 0, socket.inet_aton(src), b"\0" * 4))]
        while True:
            try:
                return self.s.sendmsg([pkt], cm, 0, (dst, 67))
            except BlockingIOError:
                select.select([], [self.s], [], 0.05)

    def send(self, c, pkt):
        self._send(c, pkt, self.server)

    def release(self, c, pkt):
        self._send(c, pkt, c.server or self.server)

    def recv(self, wait):
        out = []
        r, _, _ = select.select([self.s], [], [], wait)
        while r and len(out) < 2048:
            try:
                data, _a = self.s.recvfrom(4096)
            except (BlockingIOError, InterruptedError):
                break
            out.append(data)
            r, _, _ = select.select([self.s], [], [], 0)
        return out

    def close(self):
        self.s.close()


# ------------------------------------------------------------------ the relay topology (pure command lists; run by relay-net or the suite)
def relay_net_up_commands(relays, server, helper="dhcp-helper"):
    """Commands (to run in the namespace that will hold the relays) for relay-real: a local route for the whole 10.200.0.0/16, one veth pair per relay and
    the dhcp-helper command line. -> (list of shell commands, the dhcp-helper argv). The relay side `rlNNN` holds 10.200.N.1/24 (dhcp-helper takes giaddr from the
    receiving interface); the client side `rcNNN` has no address (the storm broadcasts on it)."""
    if not 1 <= relays <= MAX_RELAYS:
        raise ValueError(f"relays must be 1..{MAX_RELAYS}")
    cmds = ["ip route replace local 10.200.0.0/16 dev lo", "sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0",
            # the clients and the relay share one namespace, so a client's DISCOVER leaves with a local source address (the kernel picks cli1's LAN address for
            # a NIC with none) and arrives on the relay side: without accept_local the kernel drops it as a martian before dhcp-helper sees it (K9, run 365/367)
            "sysctl -qw net.ipv4.conf.all.accept_local=1 net.ipv4.conf.default.accept_local=1 net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1"]
    argv = [helper, "-n"]
    for srv in ([server] if isinstance(server, str) else server):    # one or more servers: a relay of an HA pair points at both nodes' own addresses
        argv += ["-s", srv]
    for n in range(1, relays + 1):
        rl, rc = f"rl{n:03d}", f"rc{n:03d}"
        cmds += [f"ip link add {rl} type veth peer name {rc}", f"ip addr add {relay_giaddr(n)}/24 dev {rl}", f"sysctl -qw net.ipv4.conf.{rl}.accept_local=1 net.ipv4.conf.{rl}.rp_filter=0", f"ip link set {rl} up", f"ip link set {rc} up"]
        argv += ["-i", rl]
    return cmds, argv


def relay_net_down_commands(relays):
    return [f"ip link del rl{n:03d} 2>/dev/null" for n in range(1, relays + 1)] + ["ip route del local 10.200.0.0/16 dev lo 2>/dev/null", "pkill -x dhcp-helper"]


def relay_emu_net_commands():
    """relay-emu: the replies go to 10.200.N.1:67, so the whole range must be local here."""
    return ["ip route replace local 10.200.0.0/16 dev lo"]


def dut_route_hint(client_addr):
    """What the DUT needs to answer relayed requests: the route back (schema 2 `routes`, R-RT-1) and, per relay, a Kea subnet (Q-DHCP-2, not renderable yet)."""
    return {"routes": [{"to": "10.200.0.0/16", "via": client_addr, "name": "storm-relays"}]}


def sh(cmd):
    import subprocess
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


# ------------------------------------------------------------------ the entry points
def run_storm(transport, count, start=1, rate=500.0, concurrency=500, timeout=2.0, retries=3, prefix=DEFAULT_PREFIX, mac_prefix=DEFAULT_MAC_PREFIX,
              relays=0, relayed=False, per_client_iface=False, release=False, max_seconds=300.0, clock=time.monotonic):
    """Build the clients, run them, optionally release them. -> (result dict, the Storm). The transport is created by the caller (inside the right namespace)."""
    clients = make_clients(count, start, prefix, mac_prefix, relays, "rc{n:03d}" if per_client_iface else None)
    st = Storm(transport, clients, rate, concurrency, timeout, retries, max_seconds, clock, build_kw={"giaddr": True} if relayed else {})
    res = st.run()
    if release:
        res["released"] = st.release_all()
    return res, st


def enter_netns(name):
    fd = os.open(f"/run/netns/{name}", os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", required=True, help="the interface to storm on (no default: a storm on the wrong NIC is an outage)")
    ap.add_argument("--mode", default="broadcast", choices=["broadcast", "relay-emu", "relay-real", "relay-net", "relay-net-down"])
    ap.add_argument("--count", type=int, default=1000)
    ap.add_argument("--start", type=int, default=1, help="number of the first client (storm00001 is 1)")
    ap.add_argument("--rate", type=float, default=500.0, help="clients started per second (0 = as fast as the concurrency allows)")
    ap.add_argument("--concurrency", type=int, default=500, help="clients in flight at once")
    ap.add_argument("--timeout", type=float, default=2.0, help="seconds before a DISCOVER or REQUEST is retransmitted")
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--max-seconds", type=float, default=300.0)
    ap.add_argument("--prefix", default=DEFAULT_PREFIX, help="host name prefix (storm -> storm00001)")
    ap.add_argument("--mac-prefix", default=DEFAULT_MAC_PREFIX)
    ap.add_argument("--server", help="the DHCP server (relay modes)")
    ap.add_argument("--relays", type=int, default=0, help="fictional remote subnets (relay modes)")
    ap.add_argument("--netns", help="run inside this network namespace (cli1: lan)")
    ap.add_argument("--release", action="store_true", help="DHCPRELEASE every lease at the end")
    ap.add_argument("--json", help="write the result and the lease table here")
    ap.add_argument("--allow-default-route-iface", action="store_true")
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("dhcpstorm: must run as root", file=sys.stderr)
        return 2
    if a.netns:
        enter_netns(a.netns)
    try:
        dflt = default_iface(open("/proc/net/route").read())
    except OSError:
        dflt = None
    if dflt == a.iface and not a.allow_default_route_iface:
        print(f"dhcpstorm: {a.iface} carries the default route (the management path): refused; pass --allow-default-route-iface if you mean it", file=sys.stderr)
        return 2
    if a.mode != "broadcast" and not a.relays:
        print("dhcpstorm: the relay modes need --relays", file=sys.stderr)
        return 2
    if a.mode in ("relay-emu", "relay-real", "relay-net") and not a.server:
        print("dhcpstorm: the relay modes need --server", file=sys.stderr)
        return 2
    if a.mode == "relay-net":
        cmds, helper = relay_net_up_commands(a.relays, a.server)
        for c in cmds:
            r = sh(c)
            if r.returncode:
                print(f"dhcpstorm: {c}: {r.stderr.strip()}", file=sys.stderr)
                return 1
        import subprocess
        subprocess.Popen(helper, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        print(f"{a.relays} relays up, dhcp-helper started: {' '.join(helper[:5])} ...")
        return 0
    if a.mode == "relay-net-down":
        for c in relay_net_down_commands(a.relays):
            sh(c)
        return 0
    if a.mode == "relay-emu":
        for c in relay_emu_net_commands():
            sh(c)
        tr = RelayEmuTransport(a.iface, a.server)
    else:
        tr = BroadcastTransport(a.iface, per_client_iface=a.mode == "relay-real")
    try:
        res, st = run_storm(tr, a.count, a.start, a.rate, a.concurrency, a.timeout, a.retries, a.prefix, a.mac_prefix,
                            relays=a.relays if a.mode != "broadcast" else 0, relayed=a.mode == "relay-emu",
                            per_client_iface=a.mode == "relay-real", release=a.release, max_seconds=a.max_seconds)
    finally:
        tr.close()
    print(report(res))
    if a.json:
        with open(a.json, "w") as fh:
            json.dump({"result": res, "leases": lease_table(st.clients)}, fh)
    return 0 if res["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
