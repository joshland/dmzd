#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host side of V12: a line echo server on 127.0.0.1:8799 (guests reach it as 10.0.2.2:8799); each line is logged with its time to argv[1]."""
import socket, threading, time, sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 8799)); s.listen(5)
log=open(sys.argv[1],"a")
def h(c):
    f=c.makefile("rwb")
    for line in f:
        log.write(f"{time.time():.0f} {line.decode().strip()}\n"); log.flush()
        f.write(line); f.flush()
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
