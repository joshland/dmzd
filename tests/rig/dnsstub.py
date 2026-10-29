#!/usr/bin/env python3
"""A DNS stub for the rig's forwarded-zone test: answers every A query with --answer (default 192.0.2.53) and every other type with
NOERROR and no data. Stdlib only. Run on a LAN client, so the firewall's dnsdist can forward a zone to it."""
import argparse
import socket
import struct


def qname(d, off=12):
    labels = []
    while d[off]:
        n = d[off]
        labels.append(d[off + 1:off + 1 + n].decode())
        off += 1 + n
    return ".".join(labels), off + 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--answer", default="192.0.2.53")
    a = ap.parse_args()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.bind, a.port))
    while True:
        d, peer = s.recvfrom(4096)
        if len(d) < 17:
            continue
        _, off = qname(d)
        qt = struct.unpack(">H", d[off:off + 2])[0]
        q = d[12:off + 4]
        if qt == 1:
            s.sendto(d[:2] + struct.pack(">HHHHH", 0x8580, 1, 1, 0, 0) + q + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4)
                     + socket.inet_aton(a.answer), peer)
        else:
            s.sendto(d[:2] + struct.pack(">HHHHH", 0x8580, 1, 0, 0, 0) + q, peer)


if __name__ == "__main__":
    main()
