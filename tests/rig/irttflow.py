#!/usr/bin/env python3
"""irtt probes for the rig and the local lab: fixed-rate two-way UDP streams (voice and game profiles) whose per-packet record shows an outage in
milliseconds, loss by direction, duplicates, late (reordered) packets, round-trip time and jitter. Stdlib only; the irtt binary comes from the rig
build (dmzd_build.py, pinned version) or from PATH / $IRTT.

    irttflow.py analyze FILE.json [--profile voice] [--limit max_outage_ms=500 ...]   summary of one client run; exit 1 when a limit is broken
    irttflow.py selftest                                                              a 3 s loopback run through irtt, analysed (needs irtt)
    irttflow.py serve [--bind :2112]                                                  the far end of a field test: an irtt server in the foreground
    irttflow.py probe HOST [--profile voice|game] [--seconds 60] [--local ADDR] [--repeat N --gap S] [--out DIR]
                                                                                      run a stream to HOST, print the analysis, keep the records

Used by the HA failover phases (F, G: the outage a failover causes, the number the keepalived baseline and keepalive-dmzd are compared on) and the
mesh phases (steady-state jitter and loss between every pair of sites through the tunnels). docs/ci/TESTING.md "irtt probes".
"""
import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import time

PORT = 2112
# profile -> (interval, packet length in bytes of the UDP payload). voice: G.711 at 20 ms, 160 B of audio and a 12-byte RTP header; game: a 60 Hz tick.
PROFILES = {
    "voice": ("20ms", 172),
    "game": ("16ms", 96),
}
# the limits a steady-state stream through the rig must meet, per profile (a healthy path; a failover has its own, wider limits)
STEADY = {
    "voice": {"max_loss_pct": 0.5, "max_outage_ms": 300, "max_rtt_p99_ms": 60, "max_jitter_p99_ms": 20, "max_dup": 0, "max_late": 2},
    "game": {"max_loss_pct": 0.5, "max_outage_ms": 300, "max_rtt_p99_ms": 60, "max_jitter_p99_ms": 20, "max_dup": 0, "max_late": 2},
}


def binary():
    """The irtt binary: $IRTT, else PATH; None when there is none (the callers SKIP)."""
    return os.environ.get("IRTT") or shutil.which("irtt")


def interval_ms(profile):
    v = PROFILES[profile][0]
    return float(v[:-2]) if v.endswith("ms") else float(v[:-1]) * 1000


def server_cmd(bind=f":{PORT}", hmac=None):
    """irtt server on every address (-b :PORT) in the foreground; one server serves every client, one test per client address and port."""
    # --set-src-ip: a reply leaves from the address the request came to. Bound to every address, irtt otherwise lets the kernel pick the source
    # by the route back: in the fake ISP's namespace that is its link address, not the test service's 203.0.113.10, and the pair's NAT drops
    # the reply (report-122, every rig-sa probe "[OpenTimeout] no reply from server").
    cmd = [binary() or "irtt", "server", "-b", bind, "--set-src-ip"]
    if hmac:
        cmd += [f"--hmac={hmac}"]            # irtt's flag parser wants --name=value for long options
    return cmd


def client_cmd(dst, profile, seconds, out, port=PORT, local=None, dscp=0, hmac=None):
    """irtt client: the profile's interval and length for `seconds`, the per-packet record in `out` (JSON). `local` binds the source address (the
    probe must come from the interface under test)."""
    iv, ln = PROFILES[profile]
    cmd = [binary() or "irtt", "client", "-i", iv, "-l", str(ln), "-d", f"{seconds}s", "-o", out, "--fill=rand", "-q"]
    if local:
        cmd += [f"--local={local}"]
    if dscp:
        cmd += [f"--dscp={dscp}"]
    if hmac:
        cmd += [f"--hmac={hmac}"]
    return cmd + [f"{dst}:{port}"]


def percentile(vals, p):
    if not vals:
        return None
    v = sorted(vals)
    k = max(0, min(len(v) - 1, math.ceil(p / 100.0 * len(v)) - 1))
    return v[k]


def outages(round_trips, interval):
    """Runs of consecutive lost packets: [{"start_s": offset of the first lost packet's send, "ms": the run's length (the run times the interval),
    "packets": n, "up": n lost on the way out, "down": n lost on the way back}]."""
    runs, cur = [], None
    t0 = None
    for rt in round_trips:
        sent = (rt.get("timestamps", {}).get("client", {}).get("send", {}) or {}).get("wall")
        if t0 is None and sent:
            t0 = sent
        lost = rt.get("lost", "false") != "false"
        if lost:
            if cur is None:
                off = (sent - t0) / 1e9 if (sent and t0) else rt["seqno"] * interval / 1000.0
                cur = {"start_s": round(off, 3), "packets": 0, "up": 0, "down": 0}
            cur["packets"] += 1
            if rt["lost"] == "true_up":
                cur["up"] += 1
            elif rt["lost"] == "true_down":
                cur["down"] += 1
        elif cur is not None:
            cur["ms"] = round(cur["packets"] * interval, 1)
            runs.append(cur)
            cur = None
    if cur is not None:
        cur["ms"] = round(cur["packets"] * interval, 1)
        runs.append(cur)
    return runs


def analyze(doc, profile="voice"):
    """One client run's JSON -> the numbers a test judges. A document without round trips (the client failed, no server) is {"error": ...}."""
    if not isinstance(doc, dict) or "round_trips" not in doc or "stats" not in doc:
        return {"error": "no irtt record"}
    st, rts = doc["stats"], doc["round_trips"]
    iv = interval_ms(profile)
    got = [r for r in rts if r.get("lost", "false") == "false"]
    rtt = [r["delay"]["rtt"] / 1e6 for r in got if r.get("delay", {}).get("rtt") is not None]
    ipdv = [abs(r["ipdv"]["rtt"]) / 1e6 for r in got if r.get("ipdv", {}).get("rtt") is not None]
    runs = outages(rts, iv)
    sent = st.get("packets_sent", len(rts))
    recv = st.get("packets_received", len(got))
    mean = lambda l: (sum(l) / len(l)) if l else None  # noqa: E731
    return {
        "sent": sent, "received": recv,
        "loss_pct": round(st.get("packet_loss_percent", 100.0 * (sent - recv) / sent if sent else 100.0), 3),
        "up_loss_pct": round(st.get("upstream_loss_percent", 0.0), 3), "down_loss_pct": round(st.get("downstream_loss_percent", 0.0), 3),
        "dup": st.get("duplicates", 0), "late": st.get("late_packets", 0),
        "rtt_ms": {"min": min(rtt) if rtt else None, "mean": mean(rtt), "p50": percentile(rtt, 50), "p99": percentile(rtt, 99), "max": max(rtt) if rtt else None},
        "jitter_ms": {"mean": mean(ipdv), "p99": percentile(ipdv, 99), "max": max(ipdv) if ipdv else None},
        "outages": runs,
        "longest_outage_ms": max((r["ms"] for r in runs), default=0.0),
        "timer_miss_pct": round(st.get("timer_miss_percent", 0.0), 3),
    }


def judge(res, limits):
    """The limits a result breaks, as readable strings (empty: it meets them). Keys: max_loss_pct, max_outage_ms, max_rtt_p99_ms, max_jitter_p99_ms,
    max_dup, max_late, max_timer_miss_pct (a generator that cannot keep its schedule makes every other number meaningless)."""
    if "error" in res:
        return [res["error"]]
    bad = []
    chk = [("max_loss_pct", res["loss_pct"], "loss %"), ("max_outage_ms", res["longest_outage_ms"], "longest outage ms"),
           ("max_rtt_p99_ms", res["rtt_ms"]["p99"], "rtt p99 ms"), ("max_jitter_p99_ms", res["jitter_ms"]["p99"], "jitter p99 ms"),
           ("max_dup", res["dup"], "duplicates"), ("max_late", res["late"], "late packets"), ("max_timer_miss_pct", res["timer_miss_pct"], "timer misses %")]
    for key, val, name in chk:
        lim = limits.get(key)
        if lim is not None and val is not None and val > lim:
            bad.append(f"{name} {val} > {lim}")
    return bad


def load(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def summary(res):
    if "error" in res:
        return res["error"]
    r, j = res["rtt_ms"], res["jitter_ms"]
    f = lambda v: "-" if v is None else f"{v:.2f}"  # noqa: E731
    s = (f"{res['received']}/{res['sent']} packets, loss {res['loss_pct']}% (out {res['up_loss_pct']}%, back {res['down_loss_pct']}%), "
         f"rtt {f(r['p50'])}/{f(r['p99'])}/{f(r['max'])} ms (median/p99/max), jitter p99 {f(j['p99'])} ms, dup {res['dup']}, late {res['late']}")
    if res["outages"]:
        s += "; outages " + ", ".join(f"{o['ms']:.0f} ms at {o['start_s']:.1f} s" for o in res["outages"][:6])
    return s


def _parse_limits(items):
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        out[k] = float(v)
    return out


def selftest():
    exe = binary()
    if not exe:
        print("irttflow: no irtt binary (set $IRTT or put irtt on PATH)", file=sys.stderr)
        return 77
    srv = subprocess.Popen(server_cmd("127.0.0.1:" + str(PORT + 1)), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        out = f"/tmp/irttflow-selftest-{os.getpid()}.json"
        subprocess.run(client_cmd("127.0.0.1", "voice", 3, out, port=PORT + 1), check=False, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = analyze(load(out) or {}, "voice")
        os.unlink(out) if os.path.exists(out) else None
    finally:
        srv.terminate()
    print(summary(res))
    bad = judge(res, STEADY["voice"])
    for b in bad:
        print("LIMIT", b)
    return 1 if bad else 0


def probe(host, profile, seconds, local=None, repeat=1, gap=0, outdir=None, dscp=0, hmac=None, limits=None):
    """Field use: `repeat` runs of a `profile` stream to HOST (host or host:port), each analysed and printed; the JSON records are kept in outdir (default
    ./irtt-records). Exit 1 when any run breaks the limits (STEADY for the profile unless --limit is given), 2 when irtt is missing or a run has no record."""
    if not binary():
        print("irttflow: no irtt binary: install irtt (Fedora: dnf install irtt; Arch: the AUR package, or go install github.com/heistp/irtt/cmd/irtt@latest) or set $IRTT", file=sys.stderr)
        return 2
    h, port = (host.rsplit(":", 1) + [str(PORT)])[:2] if (":" in host and host.count(":") == 1) else (host, str(PORT))
    outdir = outdir or "irtt-records"
    os.makedirs(outdir, exist_ok=True)
    rc = 0
    for i in range(repeat):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out = os.path.join(outdir, f"{stamp}-{profile}-{h.replace(':', '_')}.json")
        print(f"[{i + 1}/{repeat}] {profile} stream to {h}:{port} for {seconds} s ...", flush=True)
        cp = subprocess.run(client_cmd(h, profile, seconds, out, port=int(port), local=local, dscp=dscp, hmac=hmac), capture_output=True, text=True)
        res = analyze(load(out) or {}, profile)
        if "error" in res:
            print(f"  no record (irtt exit {cp.returncode}): {(cp.stderr or cp.stdout).strip()[-300:]}")
            rc = 2
        else:
            print("  " + summary(res))
            bad = judge(res, limits or STEADY[profile])
            for b in bad:
                print("  LIMIT", b)
            rc = rc or (1 if bad else 0)
            print(f"  record: {out}")
        if gap and i + 1 < repeat:
            time.sleep(gap)
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("file")
    a.add_argument("--profile", default="voice", choices=sorted(PROFILES))
    a.add_argument("--limit", action="append", help="key=value, e.g. max_outage_ms=500")
    sub.add_parser("selftest")
    sv = sub.add_parser("serve")
    sv.add_argument("--bind", default=f":{PORT}")
    sv.add_argument("--hmac")
    pr = sub.add_parser("probe")
    pr.add_argument("host")
    pr.add_argument("--profile", default="voice", choices=sorted(PROFILES))
    pr.add_argument("--seconds", type=int, default=60)
    pr.add_argument("--local")
    pr.add_argument("--repeat", type=int, default=1)
    pr.add_argument("--gap", type=int, default=0)
    pr.add_argument("--out")
    pr.add_argument("--dscp", type=int, default=0)
    pr.add_argument("--hmac")
    pr.add_argument("--limit", action="append", help="key=value, e.g. max_outage_ms=500")
    args = ap.parse_args(argv)
    if args.cmd == "selftest":
        return selftest()
    if args.cmd == "serve":
        if not binary():
            print("irttflow: no irtt binary", file=sys.stderr)
            return 2
        return subprocess.call(server_cmd(args.bind, args.hmac))
    if args.cmd == "probe":
        return probe(args.host, args.profile, args.seconds, args.local, args.repeat, args.gap, args.out, args.dscp, args.hmac, _parse_limits(args.limit) or None)
    res = analyze(load(args.file) or {}, args.profile)
    print(summary(res))
    limits = _parse_limits(args.limit) or STEADY[args.profile]
    bad = judge(res, limits)
    for b in bad:
        print("LIMIT", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
