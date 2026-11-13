#!/usr/bin/env python3
"""A small DHCPv4 client for the rig tests. Stdlib only, needs root (SO_BINDTODEVICE).

The rig's LAN clients have no dhcpcd or dhclient, and the tests need more than a client gives:
several MAC identities on one NIC (the reserved `client1`, a pool client, 100+ fake ones to exhaust
the pool), the raw options, a renew, a release, and a unicast DISCOVER to a server on another net.

    lease = discover_request("ens19", "02:00:00:cc:00:01", hostname="client1")
    lease.ip, lease.router, lease.dns, lease.domain, lease.lease_time

Replies are expected as broadcasts (the client sets the broadcast flag), so the NIC needs no address.
"""
import os
import random
import socket
import struct
import time

MAGIC = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7


class DhcpError(Exception):
    pass


class NoReply(DhcpError):
    pass


def mac_bytes(mac):
    return bytes(int(x, 16) for x in mac.split(":"))


def build(msgtype, xid, mac, hostname=None, requested=None, server=None, ciaddr="0.0.0.0", broadcast=True,
          params=(1, 3, 6, 15, 28, 51, 58, 59), secs=0):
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
    opts += b"\xff"
    hw = mac_bytes(mac)
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, secs, 0x8000 if broadcast else 0,
                      socket.inet_aton(ciaddr), b"\0" * 4, b"\0" * 4, b"\0" * 4, hw.ljust(16, b"\0"),
                      b"", b"")
    return pkt + MAGIC + opts


def parse(data):
    if len(data) < 240 or data[236:240] != MAGIC:
        raise DhcpError("not a DHCP packet")
    op, _htype, hlen, _hops, xid, _secs, flags = struct.unpack("!BBBBIHH", data[:12])
    ciaddr, yiaddr, siaddr, giaddr = (socket.inet_ntoa(data[i:i + 4]) for i in (12, 16, 20, 24))
    chaddr = ":".join(f"{b:02x}" for b in data[28:28 + hlen])
    opts, i = {}, 240
    while i < len(data) and data[i] != 255:
        if data[i] == 0:
            i += 1
            continue
        code, ln = data[i], data[i + 1]
        opts[code] = data[i + 2:i + 2 + ln]
        i += 2 + ln
    return {"op": op, "xid": xid, "flags": flags, "ciaddr": ciaddr, "yiaddr": yiaddr, "siaddr": siaddr,
            "giaddr": giaddr, "chaddr": chaddr, "options": opts,
            "type": opts.get(53, b"\0")[0]}


def _ips(b):
    return [socket.inet_ntoa(b[i:i + 4]) for i in range(0, len(b) - len(b) % 4, 4)]


class Lease:
    def __init__(self, pkt, mac, ifname=None):
        o = pkt["options"]
        self.mac, self.ifname = mac, ifname
        self.ip = pkt["yiaddr"]
        self.mask = socket.inet_ntoa(o[1]) if 1 in o else None
        self.prefix = bin(struct.unpack("!I", o[1])[0]).count("1") if 1 in o else None
        self.router = _ips(o.get(3, b""))
        self.dns = _ips(o.get(6, b""))
        self.domain = o[15].decode(errors="replace").rstrip("\0") if 15 in o else None
        self.server = socket.inet_ntoa(o[54]) if 54 in o else pkt["siaddr"]
        self.lease_time = struct.unpack("!I", o[51])[0] if 51 in o else None
        self.t1 = struct.unpack("!I", o[58])[0] if 58 in o else None
        self.t2 = struct.unpack("!I", o[59])[0] if 59 in o else None
        self.got = time.time()
        self.options = o
        self.ntp = _ips(o.get(42, b""))       # option 42, ntp-servers (R-TIME-7); [] when the lease has none

    def __repr__(self):
        return (f"Lease({self.mac} {self.ip}/{self.prefix} router={self.router} dns={self.dns} "
                f"domain={self.domain} server={self.server} time={self.lease_time})")


class Raw:
    """Receives DHCP replies on an interface that has no IPv4 address yet (a UDP socket cannot: the kernel
    drops the broadcast), by reading Ethernet frames and picking out udp/68."""

    def __init__(self, ifname):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        self.s.bind((ifname, 0x0800))

    def settimeout(self, t):
        self.s.settimeout(t)

    def recvfrom(self, n):
        while True:
            frame = self.s.recv(65535)
            if len(frame) < 14 + 20 + 8 or frame[12:14] != b"\x08\x00":
                continue
            ihl = (frame[14] & 15) * 4
            if frame[14 + 9] != 17:
                continue
            sport, dport = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
            if dport != 68:
                continue
            return frame[14 + ihl + 8:], None

    def close(self):
        self.s.close()


class Chan:
    """Send with a UDP socket (works without an address), receive with whatever can see the replies."""

    def __init__(self, ifname, raw=True):
        self.tx = _sock(ifname)
        self.rx = Raw(ifname) if (ifname and raw) else self.tx

    def sendto(self, data, addr):
        return self.tx.sendto(data, addr)

    def settimeout(self, t):
        self.rx.settimeout(t)

    def recvfrom(self, n):
        return self.rx.recvfrom(n)

    def close(self):
        self.tx.close()
        if self.rx is not self.tx:
            self.rx.close()


def _sock(ifname=None, bind=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if ifname:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode() + b"\0")
    if bind:
        s.bind(("0.0.0.0", 68))
    return s


def _wait(s, xid, mac, want, timeout):
    """Read until a packet for (xid, mac) of one of the wanted types arrives; NoReply on silence."""
    end = time.time() + timeout
    hw = mac.lower()
    while True:
        left = end - time.time()
        if left <= 0:
            raise NoReply(f"no reply for {mac} within {timeout}s")
        s.settimeout(left)
        try:
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            raise NoReply(f"no reply for {mac} within {timeout}s")
        try:
            p = parse(data)
        except DhcpError:
            continue
        if p["op"] == 2 and p["xid"] == xid and p["chaddr"].lower() == hw and p["type"] in want:
            return p


def discover(ifname, mac, hostname=None, timeout=4, server_ip=None, requested=None, secs=0, params=None):
    """DISCOVER; returns the OFFER packet. With server_ip the DISCOVER is unicast to that server.
    `secs` is the DHCP "seconds since the client began" field: a Kea HA standby counts a client as unanswered
    once it exceeds max-ack-delay."""
    xid = random.getrandbits(32)
    s = Chan(None if server_ip else ifname)
    try:
        s.sendto(build(DISCOVER, xid, mac, hostname, requested=requested, secs=secs, **({"params": tuple(params)} if params else {})),
                 (server_ip or "255.255.255.255", 67))
        return _wait(s, xid, mac, (OFFER,), timeout)
    finally:
        s.close()


def request(ifname, mac, offer=None, ip=None, server=None, hostname=None, timeout=4, ciaddr="0.0.0.0", params=None):
    """REQUEST (from an offer, or a renew/rebind with ciaddr); returns a Lease or raises on NAK."""
    xid = random.getrandbits(32)
    if offer is not None:
        ip = offer["yiaddr"]
        server = socket.inet_ntoa(offer["options"][54]) if 54 in offer["options"] else offer["siaddr"]
    s = Chan(ifname)
    try:
        renew = ciaddr != "0.0.0.0"
        s.sendto(build(REQUEST, xid, mac, hostname, requested=None if renew else ip,
                       server=None if renew else server, ciaddr=ciaddr, **({"params": tuple(params)} if params else {})),
                 ("255.255.255.255", 67))
        p = _wait(s, xid, mac, (ACK, NAK), timeout)
    finally:
        s.close()
    if p["type"] == NAK:
        raise DhcpError(f"NAK for {mac} {ip}")
    return Lease(p, mac, ifname)


def discover_request(ifname, mac, hostname=None, timeout=4, requested=None, params=None):
    """params: the parameter request list (option codes); the default is build()'s. Kea sends an option only when it is asked for (option 42, R-DHCP-5: add 42)."""
    return request(ifname, mac, offer=discover(ifname, mac, hostname, timeout, requested=requested, params=params),
                   hostname=hostname, timeout=timeout, params=params)


def renew(lease, timeout=4, hostname=None):
    """A real client repeats option 12 in a renewal; without it Kea stores an empty host name for the lease."""
    return request(lease.ifname, lease.mac, ip=lease.ip, server=lease.server, ciaddr=lease.ip, timeout=timeout, hostname=hostname)


def release(lease):
    xid = random.getrandbits(32)
    s = _sock(lease.ifname)
    try:
        s.sendto(build(RELEASE, xid, lease.mac, server=lease.server, ciaddr=lease.ip, broadcast=False),
                 (lease.server, 67))
    finally:
        s.close()


def random_mac(i=None):
    """A locally administered MAC; with i, a stable one (02:00:00:fa:HH:LL)."""
    if i is None:
        return "02:00:00:" + ":".join(f"{random.getrandbits(8):02x}" for _ in range(3))
    return f"02:00:00:fa:{i >> 8 & 255:02x}:{i & 255:02x}"
