#!/usr/bin/env python3
"""A small DNS load probe for phase K (docs/ci/TESTING.md "DHCP/DNS storm"): UDP queries with latency, no dig per query. Stdlib only.

    q = build_query(0x1234, "storm00001.iso1.test")        a wire-format A query
    r = parse_response(data)                                {"id", "rcode", "answers": [("A", "192.168.17.201"), ...]}
    p = Probe(server, names, rate=200, workers=4)           paced queries from threads while the storm runs
    p.start(); ...; samples = p.stop()                      [Sample(tag, name, rcode, ms or None, answers)]
    percentiles(ms_list)                                    {"n", "p50", "p95", "p99", "max"} in ms

`ns_ctx` (a context-manager factory, `suitelib.in_ns` partially applied) puts the worker sockets in the client's network namespace.
"""
import collections
import contextlib
import itertools
import math
import random
import socket
import struct
import threading
import time

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "AAAA": 28, "TXT": 16}
Sample = collections.namedtuple("Sample", "t tag name rcode ms answers")


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode()
        if not 0 < len(b) < 64:
            raise ValueError(f"bad label in {name!r}")
        out += bytes([len(b)]) + b
    return out + b"\0"


def build_query(qid, name, qtype="A", rd=True):
    return struct.pack("!HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", QTYPES[qtype], 1)


def _skip_name(data, i):
    while True:
        n = data[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n


def parse_response(data):
    """Header, and the A/AAAA/CNAME answers; raises ValueError on a short packet."""
    if len(data) < 12:
        raise ValueError("short DNS packet")
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    i = 12
    for _ in range(qd):
        i = _skip_name(data, i) + 4
    ans = []
    for _ in range(an):
        i = _skip_name(data, i)
        typ, _cls, _ttl, ln = struct.unpack("!HHIH", data[i:i + 10])
        rd = data[i + 10:i + 10 + ln]
        i += 10 + ln
        if typ == 1 and ln == 4:
            ans.append(("A", socket.inet_ntoa(rd)))
        elif typ == 28 and ln == 16:
            ans.append(("AAAA", socket.inet_ntop(socket.AF_INET6, rd)))
        else:
            ans.append((str(typ), rd.hex()))
    return {"id": qid, "rcode": RCODES.get(flags & 15, f"RCODE{flags & 15}"), "tc": bool(flags & 0x200), "answers": ans}


def percentile(sorted_values, q):
    if not sorted_values:
        return None
    return sorted_values[min(len(sorted_values) - 1, max(0, math.ceil(q * len(sorted_values)) - 1))]


def percentiles(ms_list):
    v = sorted(ms_list)
    r = lambda x: None if x is None else round(x, 2)  # noqa: E731
    return {"n": len(v), "p50": r(percentile(v, 0.5)), "p95": r(percentile(v, 0.95)), "p99": r(percentile(v, 0.99)), "max": r(v[-1] if v else None)}


def summarize(samples, tag=None):
    """Per tag (or one tag): counts by rcode, timeouts (ms None) and the latency percentiles of the answered queries."""
    rows = [s for s in samples if tag is None or s.tag == tag]
    codes = collections.Counter(s.rcode for s in rows)
    to = sum(1 for s in rows if s.ms is None)
    return {"n": len(rows), "rcodes": dict(codes), "timeouts": to, "servfail": codes.get("SERVFAIL", 0),
            "lat_ms": percentiles([s.ms for s in rows if s.ms is not None])}


def query_once(sock, server, name, qtype="A", timeout=1.0, port=53):
    """One query on an open socket: (rcode or 'TIMEOUT', milliseconds or None, answers)."""
    qid = random.getrandbits(16)
    t0 = time.monotonic()
    sock.sendto(build_query(qid, name, qtype), (server, port))
    end = t0 + timeout
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return "TIMEOUT", None, []
        sock.settimeout(left)
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            return "TIMEOUT", None, []
        try:
            r = parse_response(data)
        except ValueError:
            continue
        if r["id"] == qid:
            return r["rcode"], (time.monotonic() - t0) * 1000.0, r["answers"]


class Probe:
    """Paced queries from `workers` threads. names: a callable tag -> (name, qtype) chosen per query, or a dict {tag: [names]} (round robin, tag weights equal).
    Every answered or timed-out query is a Sample."""

    def __init__(self, server, names, rate=200.0, workers=4, timeout=1.0, ns_ctx=None, port=53):
        self.server, self.rate, self.workers, self.timeout, self.port = server, rate, workers, timeout, port
        self.ns_ctx = ns_ctx or (lambda: contextlib.nullcontext())
        self.cycle = {t: itertools.cycle(list(v)) for t, v in names.items() if v} if isinstance(names, dict) else None
        self.tags = list(self.cycle) if self.cycle else []
        self.pick = names if callable(names) else self._pick
        self.samples = []
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.threads = []

    def _pick(self, i):
        tag = self.tags[i % len(self.tags)]
        with self.lock:
            return tag, next(self.cycle[tag]), "A"

    def _run(self, k):
        per = self.workers / max(self.rate, 0.01)
        with self.ns_ctx():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        i, nxt = k, time.monotonic()
        try:
            while not self.stopping.is_set():
                tag, name, qtype = self.pick(i)
                rcode, ms, ans = query_once(s, self.server, name, qtype, self.timeout, self.port)
                with self.lock:
                    self.samples.append(Sample(time.time(), tag, name, rcode, ms, ans))
                i += self.workers
                nxt += per
                d = nxt - time.monotonic()
                if d > 0:
                    self.stopping.wait(d)
                else:
                    nxt = time.monotonic()
        finally:
            s.close()

    def start(self):
        for k in range(self.workers):
            th = threading.Thread(target=self._run, args=(k,), daemon=True)
            th.start()
            self.threads.append(th)
        return self

    def stop(self):
        self.stopping.set()
        for th in self.threads:
            th.join(self.timeout + 2)
        return list(self.samples)


def resolve_all(server, expect, workers=8, timeout=1.0, retries=2, ns_ctx=None, port=53, deadline=None):
    """Resolve every name of `expect` ({name: ip}) once (retrying a timeout): -> (samples, wrong) where wrong is [(name, rcode, got)] for answers that are not
    NOERROR with exactly that one A record. Used to check that every serialized host name of a storm resolves to its lease."""
    items = list(expect.items())
    out, wrong, lock = [], [], threading.Lock()
    ns_ctx = ns_ctx or (lambda: contextlib.nullcontext())

    def work(k):
        with ns_ctx():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for name, ip in items[k::workers]:
                if deadline and time.monotonic() > deadline:
                    return
                for _ in range(retries + 1):
                    rcode, ms, ans = query_once(s, server, name, "A", timeout, port)
                    if rcode != "TIMEOUT":
                        break
                with lock:
                    out.append(Sample(time.time(), "verify", name, rcode, ms, ans))
                    got = sorted(a for t, a in ans if t == "A")
                    if rcode != "NOERROR" or got != [ip]:
                        wrong.append((name, rcode, got))
        finally:
            s.close()

    ths = [threading.Thread(target=work, args=(k,), daemon=True) for k in range(workers)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    return out, wrong


def settle_names(server, expect, limit, workers=8, timeout=0.5, ns_ctx=None, port=53, step=0.5):
    """Poll until every name answers as `expect` says ({name: ip}, or {name: None} for "gone": NXDOMAIN with no answer), or `limit` seconds pass.
    -> (still_wrong [(name, rcode, got)], seconds until the last name matched or the limit, {name: seconds it took to match})."""
    items = list(expect.items())
    done, wrong, lock = {}, {}, threading.Lock()
    t0 = time.monotonic()
    ns_ctx = ns_ctx or (lambda: contextlib.nullcontext())

    def work(k):
        with ns_ctx():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            pending = items[k::workers]
            while pending:
                nxt = []
                for name, ip in pending:
                    rcode, ms, ans = query_once(s, server, name, "A", timeout, port)
                    got = sorted(a for t, a in ans if t == "A")
                    ok = (rcode == "NXDOMAIN" and not ans) if ip is None else (rcode == "NOERROR" and got == [ip])
                    with lock:
                        if ok:
                            done[name] = time.monotonic() - t0
                            wrong.pop(name, None)
                        else:
                            wrong[name] = (name, rcode, got)
                    if not ok:
                        nxt.append((name, ip))
                pending = nxt
                if pending:
                    if time.monotonic() - t0 >= limit:
                        return
                    time.sleep(step)
        finally:
            s.close()

    ths = [threading.Thread(target=work, args=(k,), daemon=True) for k in range(workers)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    return list(wrong.values()), (max(done.values()) if done and not wrong else time.monotonic() - t0), done
