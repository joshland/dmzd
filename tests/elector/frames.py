# SPDX-License-Identifier: GPL-2.0-only
"""An attacker on a heartbeat segment for tests/elector/lab.py (docs/dev/ELECTOR-TORTURE.md, S5): it has no key, only the wire.

    frames.py flood  <iface> <port> <seconds>                 forged frames (valid JSON, a wrong signature) as fast as it can send; prints the count
    frames.py record <iface> <port> <file>                    every heartbeat frame seen, one JSON line each, until killed
    frames.py replay <iface> <port> <file> <from> <seconds>   the recorded frames of node <from>, oldest first, one a second (the advert rate)
"""
import json
import socket
import struct
import sys
import time


def sender(iface):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex(iface))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
    return s


def main(a):
    mode, iface, port = a[0], a[1], int(a[2])
    dst = ("ff02::1", port, 0, socket.if_nametoindex(iface))
    if mode == "flood":
        s, end, n = sender(iface), time.time() + float(a[3]), 0
        adv = json.dumps({"From": "n2", "State": 2, "Priority": 255, "Epoch": 1 << 40, "Preempt": True, "Boot": 7, "Seq": 1, "Hears": ["n1"]})
        while time.time() < end:
            for i in range(200):
                s.sendto(json.dumps({"a": json.loads(adv) | {"Seq": n + i}, "s": "%064x" % (n + i)}).encode(), dst)
            n += 200
        print(n)
    elif mode == "record":
        r = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        r.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        r.bind(("::", port, 0, 0))
        mreq = socket.inet_pton(socket.AF_INET6, "ff02::1") + struct.pack("@I", socket.if_nametoindex(iface))
        try:
            r.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        except OSError:
            pass                                    # all-nodes is joined on every interface already
        with open(a[3], "a") as fh:
            while True:
                b = r.recv(4096)
                fh.write(b.decode(errors="replace") + "\n")
                fh.flush()
    elif mode == "replay":
        frames = []
        for ln in open(a[3]):
            try:
                f = json.loads(ln)
                if json.loads(f["a"] if isinstance(f["a"], str) else json.dumps(f["a"])).get("From") == a[4]:
                    frames.append(ln.strip().encode())
            except (ValueError, KeyError, TypeError):
                pass
        s, end, i = sender(iface), time.time() + float(a[5]), 0
        while frames and time.time() < end:
            s.sendto(frames[i % len(frames)], dst)
            i += 1
            time.sleep(1)
        print(len(frames), i)


if __name__ == "__main__":
    main(sys.argv[1:])
