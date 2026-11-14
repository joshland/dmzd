#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CPU and wall time of one Kea hook invocation (R-DNSN-13, Q-DNS-10): runs a hook program N times against a fake names socket and prints the user+sys CPU
and the wall time per invocation.

    make hook && python3 tools/hook_bench.py bin/kea-leaselink
    go build -o /tmp/dmzd ./cmd/dmzd && python3 tools/hook_bench.py "/tmp/dmzd dns-hook"      # the Go child, for comparison
"""
import os
import resource
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time


def main():
    cmd = shlex.split(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 500
    root = tempfile.mkdtemp(prefix="hb")
    os.makedirs(root + "/run/dmz")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(root + "/run/dmz/dnsnames.sock")
    srv.listen(128)

    def serve():
        while True:
            c, _ = srv.accept()
            c.recv(65536)
            c.sendall(b'{"ok":true}\n')
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    env = {"DMZ_ROOT": root, "KEA_LEASE4_ADDRESS": "192.168.17.50", "KEA_LEASE4_HOSTNAME": "printer", "KEA_LEASE4_HWADDR": "02:00:00:aa:bb:cc",
           "KEA_LEASE4_VALID_LIFETIME": "3600", "KEA_LEASE4_CLTT": "1794000000", "KEA_LEASE4_STATE": "0"}
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    for _ in range(n):
        subprocess.run(cmd + ["lease4_committed"], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wall = time.monotonic() - t0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    print("%s: %d runs, %.2f ms CPU (user+sys) and %.2f ms wall per invocation" % (sys.argv[1], n, cpu / n * 1000, wall / n * 1000))


if __name__ == "__main__":
    main()
