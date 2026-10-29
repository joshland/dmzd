#!/usr/bin/env python3
"""A TCP echo server on an IPv6 address (phase B, session survival over IPv6). Stdlib only.

    v6hold.py --bind 2001:db8:6:ffff::1 --port 9005

Each connection gets `hello\\n`, then every line it sends is echoed back until the client closes.
"""
import argparse
import socket
import threading


def serve(conn):
    try:
        conn.sendall(b"hello\n")
        while True:
            data = conn.recv(256)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", type=int, default=9005)
    a = ap.parse_args()
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a.bind, a.port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
