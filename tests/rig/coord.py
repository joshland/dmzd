#!/usr/bin/env python3
"""Rig coordinator, run on cliw (systemd-run unit rig-coord). Stdlib only.

Two jobs:

1. Barriers and a tiny key/value store, so the per-node stories of one suite phase (which run as
   parallel CI jobs on different nodes) can wait for each other and pass values (a leased address,
   an enrollment blob). A node that crashes tells the server (`dead`) and the barriers stop waiting
   for it.
2. Test services on the client net that the LAN clients and the DUTs reach as "the internet":
     tcp/8081  HTTP, answers JSON {"service","client"} with the address it sees
     tcp/9000  line echo, first line is a banner naming the address it sees
     udp/9001  echo, prefixed with the address it sees
     tcp/9002  hold: echoes every line, keeps the connection open (long-lived flow test)
     tcp/5201+udp/5201 are left to iperf3 (started separately)

Protocol on tcp/7788: one JSON object per line, one JSON reply per line.
    {"op":"barrier","phase":P,"name":N,"who":NODE,"nodes":[...],"timeout":S}
    {"op":"put","phase":P,"k":K,"v":V}      {"op":"get","phase":P,"k":K,"timeout":S}
    {"op":"dead","phase":P,"who":NODE}      {"op":"reset","phase":P}     {"op":"ping"}
    {"op":"hb","phase":P,"who":NODE}        heartbeat: a node silent for 90 s after its first one counts as dead
"""
import argparse
import json
import os
import socket
import socketserver
import sys
import threading
import time

DMZD_TGZ = "/var/lib/dmz-rig/dmzd.tgz"       # built by dmzd_build.py on cliw; served read-only at GET /dmzd.tgz

PORT = 7788
STATE = {}
LOCK = threading.Condition()


DEAD_AFTER = 90          # seconds without a heartbeat: a node that has been heard from and then went silent is dead


def phase_state(p):
    return STATE.setdefault(p, {"barriers": {}, "kv": {}, "dead": set(), "seen": {}})


def silent(st, nodes):
    """Nodes that sent heartbeats and then stopped (cannot reach us, or died): nobody should wait for them."""
    now = time.time()
    return {n for n in nodes if n in st["seen"] and now - st["seen"][n] > DEAD_AFTER}


def op_barrier(req):
    st_name, who = req["name"], req["who"]
    nodes = set(req["nodes"])
    deadline = time.time() + float(req.get("timeout", 300))
    with LOCK:
        st = phase_state(req["phase"])
        b = st["barriers"].setdefault(st_name, set())
        b.add(who)
        LOCK.notify_all()
        while not nodes <= (b | st["dead"] | silent(st, nodes)):
            left = deadline - time.time()
            if left <= 0:
                return {"ok": False, "missing": sorted(nodes - b - st["dead"])}
            LOCK.wait(min(left, 5))
        return {"ok": True, "dead": sorted((st["dead"] | silent(st, nodes)) & nodes)}


def op_put(req):
    with LOCK:
        phase_state(req["phase"])["kv"][req["k"]] = req["v"]
        LOCK.notify_all()
    return {"ok": True}


def op_get(req):
    deadline = time.time() + float(req.get("timeout", 120))
    with LOCK:
        kv = phase_state(req["phase"])["kv"]
        while req["k"] not in kv:
            left = deadline - time.time()
            if left <= 0:
                return {"ok": False}
            LOCK.wait(min(left, 5))
        return {"ok": True, "v": kv[req["k"]]}


def op_dead(req):
    with LOCK:
        phase_state(req["phase"])["dead"].add(req["who"])
        LOCK.notify_all()
    return {"ok": True}


def op_hb(req):
    with LOCK:
        phase_state(req["phase"])["seen"][req["who"]] = time.time()
    return {"ok": True}


def op_reset(req):
    with LOCK:
        STATE.pop(req["phase"], None)
        LOCK.notify_all()
    return {"ok": True}


OPS = {"hb": op_hb, "barrier": op_barrier, "put": op_put, "get": op_get, "dead": op_dead, "reset": op_reset,
       "ping": lambda r: {"ok": True}}


class Ctl(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            try:
                req = json.loads(line)
                rep = OPS[req["op"]](req)
            except Exception as ex:                          # noqa: BLE001
                rep = {"ok": False, "error": f"{type(ex).__name__}: {ex}"}
            self.wfile.write((json.dumps(rep) + "\n").encode())
            self.wfile.flush()


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ------------------------------------------------------------------ services
class Http(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                parts = line.split()
                if len(parts) >= 2 and parts[0] == b"GET" and parts[1].split(b"?")[0] == b"/dmzd.tgz":
                    self.send_tarball()
                    return
                body = json.dumps({"service": NAME, "client": self.client_address[0]}).encode()
                self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                                 b"Content-Length: %d\r\n\r\n" % len(body) + body)
                self.wfile.flush()
                return
        except OSError:
            return


    def send_tarball(self):
        """GET /dmzd.tgz: the dmzd build of this run, exactly that path (no file name comes from the request)."""
        try:
            with open(DMZD_TGZ, "rb") as fh:
                data = fh.read()
        except OSError:
            self.wfile.write(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            return
        self.wfile.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
        self.wfile.flush()


class Banner(socketserver.StreamRequestHandler):
    """tcp/9000: banner line, then echo lines until the peer closes."""

    def handle(self):
        try:
            self.wfile.write(f"{NAME}-tcp {self.client_address[0]}\n".encode())
            for line in self.rfile:
                self.wfile.write(line)
        except OSError:
            return


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(f"{NAME} {self.client_address[0]} ".encode() + data, self.client_address)


def serve(bind, name, ctl=True, ports=None):
    global NAME
    NAME = name
    ports = ports or {}
    servers = []

    def start(srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)

    if ctl:
        start(Server((bind, PORT), Ctl))
    start(Server((bind, ports.get("http", 8081)), Http))
    start(Server((bind, ports.get("tcp", 9000)), Banner))
    start(Server((bind, ports.get("hold", 9002)), Banner))

    class U(socketserver.ThreadingMixIn, socketserver.UDPServer):
        allow_reuse_address = True
        daemon_threads = True

    start(U((bind, ports.get("udp", 9001)), UdpEcho))
    return servers


NAME = "cliw"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--name", default="cliw")
    ap.add_argument("--no-ctl", action="store_true", help="services only (a client's own web service)")
    ap.add_argument("--http", type=int, default=8081)
    ap.add_argument("--tcp", type=int, default=9000)
    ap.add_argument("--udp", type=int, default=9001)
    ap.add_argument("--hold", type=int, default=9002)
    a = ap.parse_args()
    serve(a.bind, a.name, ctl=not a.no_ctl, ports={"http": a.http, "tcp": a.tcp, "udp": a.udp, "hold": a.hold})
    print(f"coord: {a.name} on {a.bind} (ctl={'no' if a.no_ctl else PORT})", flush=True)
    while True:
        time.sleep(3600)


# ------------------------------------------------------------------- client
def call(host, req, timeout=330):
    s = socket.create_connection((host, PORT), timeout=10)
    try:
        s.settimeout(timeout)
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf)
    finally:
        s.close()


if __name__ == "__main__":
    sys.exit(main())
