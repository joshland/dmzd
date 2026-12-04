#!/usr/bin/env python3
"""TCP flow survival through a failover: N long-lived connections through the pair, each exchanging a small message at a fixed pace, so that a takeover
that loses established flows (a reset, or silence that never ends) shows as a number: how many of the N survived, and the longest silence of each.
Complements irttflow.py (UDP: the outage in milliseconds): a pair can restore a UDP stream at once and still lose every TCP connection that was open.
Stdlib only.

    tcpflows.py serve [--bind :2113]                        the far end: echoes every line, and pushes a byte every --push seconds on each connection
    tcpflows.py probe HOST [--port 2113] [--flows 20] [--seconds 60] [--pace 1.0] [--out FILE] [--limit max_dead=0 --limit max_gap_ms=5000]
                                                            open the flows, run them, print the summary, write the per-flow record (JSON)
    tcpflows.py analyze FILE [--limit ...]                  summary of a record; exit 1 when a limit is broken
    tcpflows.py selftest                                    a 3 s loopback run, analysed

A flow is *dead* when the connection was reset or closed, or went silent for the rest of the run (no echo in the last 3 x max(pace, 1) s). The gap of a flow
is its longest time between two echoes. The record has wall-clock start times in UTC, so a gap lines up with the journals of both nodes
(`dmzctl diag --since`). docs/ci/TESTING.md "tcpflows".
"""
import argparse
import json
import socket
import sys
import threading
import time

PORT = 2113
LIMITS = {"max_dead": 0, "max_gap_ms": 5000}


def serve(bind=f":{PORT}", push=1.0, stop=None):
    host, _, port = bind.rpartition(":")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host or "0.0.0.0", int(port)))
    srv.listen(256)
    srv.settimeout(0.5)

    def handle(c):
        c.settimeout(0.2)
        last = time.time()
        try:
            while not (stop and stop.is_set()):
                try:
                    d = c.recv(4096)
                    if not d:
                        return
                    c.sendall(d)                       # the echo: the client's round trip
                except socket.timeout:
                    pass
                if push and time.time() - last >= push:
                    c.sendall(b".")                    # the server speaks first sometimes: a push after a quiet time, as a push service does
                    last = time.time()
        except OSError:
            pass
        finally:
            c.close()

    try:
        while not (stop and stop.is_set()):
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    finally:
        srv.close()


def _flow(i, host, port, seconds, pace, t_end, out):
    rec = {"flow": i, "opened": False, "echoes": [], "error": ""}
    out[i] = rec
    try:
        s = socket.create_connection((host, port), timeout=5)
    except OSError as e:
        rec["error"] = f"connect: {e}"
        return
    rec["opened"] = True
    s.settimeout(0.25)
    seq = 0
    nxt = time.time()
    buf = b""
    sent = {}
    try:
        while time.time() < t_end:
            now = time.time()
            if now >= nxt:
                seq += 1
                msg = f"{i}:{seq}\n".encode()
                sent[seq] = now
                s.sendall(msg)
                nxt += pace
            try:
                d = s.recv(4096)
            except socket.timeout:
                continue
            if not d:
                rec["error"] = "closed by the peer"
                return
            buf += d
            while b"\n" in buf:
                line, _, buf = buf.partition(b"\n")
                try:
                    n = int(line.split(b":")[1])
                except (IndexError, ValueError):
                    continue
                if n in sent:
                    rec["echoes"].append(round(time.time(), 3))
    except ConnectionResetError:
        rec["error"] = "reset"
    except OSError as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        s.close()


def probe(host, port=PORT, flows=20, seconds=60, pace=1.0):
    t0 = time.time()
    t_end = t0 + seconds
    out = {}
    ths = []
    for i in range(flows):
        th = threading.Thread(target=_flow, args=(i, host, port, seconds, pace, t_end, out), daemon=True)
        th.start()
        ths.append(th)
        time.sleep(min(0.05, seconds / max(flows, 1) / 4))
    for th in ths:
        th.join(seconds + 15)
    return {"host": host, "port": port, "flows": flows, "seconds": seconds, "pace": pace, "start_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t0)),
            "start": round(t0, 3), "end": round(t_end, 3), "records": [out[k] for k in sorted(out)]}


def analyze(doc):
    """Per flow: dead or alive, the longest gap between echoes (and where in the run it began); then the totals."""
    pace = float(doc.get("pace", 1.0))
    quiet = 3 * max(pace, 1.0)
    end = doc["end"]
    per = []
    for r in doc["records"]:
        e = r["echoes"]
        gaps = [(e[k + 1] - e[k], e[k]) for k in range(len(e) - 1)]
        gap, at = max(gaps) if gaps else (0.0, doc["start"])
        tail = end - e[-1] if e else None
        dead = (not r["opened"]) or bool(r["error"]) or (tail is None) or tail > quiet
        if e and tail is not None and tail > gap:
            gap, at = tail, e[-1]
        per.append({"flow": r["flow"], "dead": dead, "error": r["error"], "echoes": len(e), "gap_ms": round(gap * 1000), "gap_at": round(at - doc["start"], 1)})
    gaps = sorted(p["gap_ms"] for p in per)
    return {"flows": len(per), "dead": sum(p["dead"] for p in per), "alive": sum(not p["dead"] for p in per),
            "gap_ms_median": gaps[len(gaps) // 2] if gaps else 0, "gap_ms_max": gaps[-1] if gaps else 0, "per_flow": per}


def judge(res, limits=None):
    lim = dict(LIMITS, **(limits or {}))
    bad = []
    if res["dead"] > lim["max_dead"]:
        bad.append(f"dead flows {res['dead']} > {lim['max_dead']}")
    if res["gap_ms_max"] > lim["max_gap_ms"]:
        bad.append(f"longest gap ms {res['gap_ms_max']} > {lim['max_gap_ms']}")
    return bad


def summary(res):
    s = f"{res['alive']}/{res['flows']} flows alive, {res['dead']} dead, gap median {res['gap_ms_median']} ms, longest {res['gap_ms_max']} ms"
    d = [p for p in res["per_flow"] if p["dead"]][:3]
    if d:
        s += "; dead: " + ", ".join(f"#{p['flow']} {p['error'] or 'silent'} (last echo before {p['gap_at']} s)" for p in d)
    return s


def _limits(items):
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        out[k] = float(v) if "." in v else int(v)
    return out


def selftest():
    stop = threading.Event()
    th = threading.Thread(target=serve, args=("127.0.0.1:0".replace(":0", ":25913"), 0.5, stop), daemon=True)
    th.start()
    time.sleep(0.3)
    doc = probe("127.0.0.1", 25913, flows=5, seconds=3, pace=0.2)
    stop.set()
    res = analyze(doc)
    print(summary(res))
    return 0 if not judge(res) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve")
    sv.add_argument("--bind", default=f":{PORT}")
    sv.add_argument("--push", type=float, default=1.0)
    pr = sub.add_parser("probe")
    pr.add_argument("host")
    pr.add_argument("--port", type=int, default=PORT)
    pr.add_argument("--flows", type=int, default=20)
    pr.add_argument("--seconds", type=int, default=60)
    pr.add_argument("--pace", type=float, default=1.0)
    pr.add_argument("--out")
    pr.add_argument("--limit", action="append")
    an = sub.add_parser("analyze")
    an.add_argument("file")
    an.add_argument("--limit", action="append")
    sub.add_parser("selftest")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        serve(a.bind, a.push)
        return 0
    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "probe":
        doc = probe(a.host, a.port, a.flows, a.seconds, a.pace)
        out = a.out or time.strftime("tcpflows-%Y%m%d-%H%M%S.json", time.gmtime(doc["start"]))
        json.dump(doc, open(out, "w"))
        print(f"record: {out} (started {doc['start_utc']} UTC)")
    else:
        doc = json.load(open(a.file))
    res = analyze(doc)
    print(summary(res))
    bad = judge(res, _limits(a.limit))
    for b in bad:
        print("LIMIT", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
