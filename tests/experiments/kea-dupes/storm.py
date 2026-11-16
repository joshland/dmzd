#!/usr/bin/env python3
"""A DHCP storm client: python3 storm.py IFACE COUNT RATE. COUNT clients do DISCOVER, OFFER, REQUEST, ACK through one socket, started at RATE
clients per second. Prints one line per ACK ("ACK <mac> <addr> <server-id>") and a summary with the addresses that two clients both got ACKed."""
import random, select, socket, struct, sys, time

iface, count, rate = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
MAGIC = b'\x63\x82\x53\x63'

def pkt(op_type, xid, mac, extra=b''):
    hdr = struct.pack('!BBBBIHH4s4s4s4s16s64s128s4s', 1, 1, 6, 0, xid, 0, 0x8000, b'\0'*4, b'\0'*4, b'\0'*4, b'\0'*4, mac + b'\0'*10, b'', b'', MAGIC)
    return hdr + bytes([53, 1, op_type]) + extra + bytes([255])

def opts(data):
    o, i, d = data[240:], 0, {}
    while i < len(o) and o[i] != 255:
        if o[i] == 0: i += 1; continue
        d[o[i]] = o[i+2:i+2+o[i+1]]; i += 2 + o[i+1]
    return d

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.bind(('0.0.0.0', 68)); s.setblocking(False)

clients = {}   # xid -> dict(mac, state, addr, sid, t)
for n in range(count):
    mac = bytes([0x02, 0x5a, (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255]); xid = 0x10000000 + n
    clients[xid] = {'mac': mac, 'state': 'new', 'sent': 0}
acked = {}     # addr -> [(mac, sid)]
start = time.time(); nxt = 0; deadline = start + count / rate + 25
while time.time() < deadline:
    now = time.time()
    while nxt < count and now - start >= nxt / rate:
        xid = 0x10000000 + nxt; c = clients[xid]; c['state'] = 'discover'; c['sent'] = now
        s.sendto(pkt(1, xid, c['mac']), ('255.255.255.255', 67)); nxt += 1
    # retransmit anything that has waited too long
    for xid, c in clients.items():
        if c['state'] in ('discover', 'request') and now - c['sent'] > 3 and c.get('tries', 0) < 3:
            c['tries'] = c.get('tries', 0) + 1; c['sent'] = now
            if c['state'] == 'discover': s.sendto(pkt(1, xid, c['mac']), ('255.255.255.255', 67))
            else: s.sendto(pkt(3, xid, c['mac'], bytes([50, 4]) + c['addr'] + bytes([54, 4]) + c['sid']), ('255.255.255.255', 67))
    r, _, _ = select.select([s], [], [], 0.01)
    while r:
        try: data, _ = s.recvfrom(2048)
        except BlockingIOError: break
        if len(data) < 241: continue
        xid = struct.unpack('!I', data[4:8])[0]; c = clients.get(xid)
        if not c: continue
        o = opts(data); mt = o.get(53, b'\0')[0]
        if mt == 2 and c['state'] == 'discover':      # OFFER
            c['addr'] = data[16:20]; c['sid'] = o.get(54, b'\0\0\0\0'); c['state'] = 'request'; c['sent'] = time.time(); c['tries'] = 0
            s.sendto(pkt(3, xid, c['mac'], bytes([50, 4]) + c['addr'] + bytes([54, 4]) + c['sid']), ('255.255.255.255', 67))
        elif mt == 5 and c['state'] == 'request':     # ACK
            c['state'] = 'done'; a = socket.inet_ntoa(data[16:20])
            acked.setdefault(a, []).append((c['mac'].hex(), socket.inet_ntoa(c['sid'])))
        elif mt == 6 and c['state'] == 'request':     # NAK
            c['state'] = 'nak'
        r, _, _ = select.select([s], [], [], 0)
    if all(c['state'] in ('done', 'nak') for c in clients.values()) and nxt >= count: break
done = sum(1 for c in clients.values() if c['state'] == 'done'); nak = sum(1 for c in clients.values() if c['state'] == 'nak')
dups = {a: v for a, v in acked.items() if len(v) > 1}
print(f'clients {count} acked {done} nak {nak} other {count - done - nak} addresses {len(acked)} duplicates {len(dups)}')
for a, v in sorted(dups.items()): print('DUP', a, v)
