#!/usr/bin/env python3
"""A stand-in for the tunnel broker's update endpoint (phase V, 6in4). Stdlib only.

    broker_stub.py --bind 10.77.5.165 --port 8099 --user rigtest --key rig-update-key --log /var/lib/dmz-rig/broker.log

With --tls-cert and --tls-key it serves https (the box refuses an http update URL: SR-002).
GET /nic/update?hostname=<id> with HTTP basic auth: `good <client ip>` when the credentials match, 401 `badauth` otherwise. Every request
is appended to the log as one JSON line {path, user, ok, client}; the password is never written anywhere.
"""
import argparse
import base64
import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--user", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    a = ap.parse_args()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hdr = self.headers.get("Authorization", "")
            user = ""
            ok = False
            if hdr.startswith("Basic "):
                try:
                    user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
                    ok = user == a.user and pw == a.key
                except ValueError:
                    pass
            with open(a.log, "a") as fh:
                fh.write(json.dumps({"path": self.path, "user": user, "ok": ok, "client": self.client_address[0], "t": int(time.time())}) + "\n")
            body = (f"good {self.client_address[0]}" if ok else "badauth").encode()
            self.send_response(200 if ok else 401)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = HTTPServer((a.bind, a.port), H)
    if a.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.tls_cert, a.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
