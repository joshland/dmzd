# SPDX-License-Identifier: GPL-2.0-only
"""A stand-in for journald's syslog socket (tests/keepalived6/journal.sh): binds PATH, writes what it reads to LOG, and while the file STUCK
exists stops reading and fills its own receive queue, as a journald blocked on a dead disk does once the box's other loggers have filled it.
Usage: jd.py PATH LOG STUCK"""
import os
import socket
import sys
import time

path, log, stuck = sys.argv[1:4]
os.makedirs(os.path.dirname(path), exist_ok=True)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(path)
s.settimeout(0.05)
with open(log, "a", buffering=1) as out:
    while True:
        if os.path.exists(stuck):
            f = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            n = 0
            try:
                while True:
                    f.sendto(b"<14>filler: another daemon's message", socket.MSG_DONTWAIT, path)
                    n += 1
            except OSError:
                pass
            out.write(f"jd: stuck, queue filled with {n} messages\n")
            while os.path.exists(stuck):
                time.sleep(0.05)
            out.write("jd: reading again\n")
            continue
        try:
            b = s.recv(8192)
        except (TimeoutError, socket.timeout):
            continue
        if not b.startswith(b"<14>filler"):
            out.write(b.decode(errors="replace") + "\n")
