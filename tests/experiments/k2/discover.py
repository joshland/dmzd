#!/usr/bin/env python3
"""A DHCP client for one DISCOVER: python3 discover.py IFACE [TIMEOUT]. Prints OFFER <yiaddr> <server-id> on success, TIMEOUT otherwise."""
import os, socket, struct, sys, time, random

iface = sys.argv[1]
timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 8.0
mac = bytes([0x02, 0, 0, 0, random.randrange(256), random.randrange(256)])
xid = random.randrange(1 << 32)
pkt = struct.pack('!BBBBIHH4s4s4s4s16s64s128s4s', 1, 1, 6, 0, xid, 0, 0x8000, b'\0'*4, b'\0'*4, b'\0'*4, b'\0'*4, mac + b'\0'*10, b'', b'', b'\x63\x82\x53\x63')
pkt += bytes([53, 1, 1, 55, 3, 1, 3, 6, 255])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
s.bind(('0.0.0.0', 68))
s.settimeout(1.0)
end = time.time() + timeout
while time.time() < end:
    s.sendto(pkt, ('255.255.255.255', 67))
    try:
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        continue
    if len(data) > 240 and struct.unpack('!I', data[4:8])[0] == xid:
        yi = socket.inet_ntoa(data[16:20])
        opts, i, sid = data[240:], 0, ''
        while i < len(opts) and opts[i] != 255:
            if opts[i] == 0: i += 1; continue
            if opts[i] == 54: sid = socket.inet_ntoa(opts[i+2:i+6])
            i += 2 + opts[i+1]
        print('OFFER', yi, sid); sys.exit(0)
print('TIMEOUT'); sys.exit(1)
