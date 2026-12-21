#!/usr/bin/env python3
"""Load, torture and sampling tools for the rig's soak and torture phase (docs/ci/TESTING.md tier 5). Stdlib only (iperf3 for throughput).

    stress.py serve  [--bind IP]                          sink and hold servers (tcp/9100 sink, tcp/9101 hold) next to coord.py's services
    stress.py load   --host IP [--seconds N ...]          cli1: HTTP and UDP request load, long-lived holders, optional iperf3 windows
    stress.py sample --out FILE [--seconds N] [--every S] a DUT: a CSV of dmzd and service RSS, fds, conntrack, memory, HA state
    stress.py judge  FILE [--first-min M]                 the soak verdicts on a sample CSV, as JSON

The functions are imported by suite_s.py; every one returns plain data so the suite decides pass or fail (R-<AREA> ids sit in suite_s.py).
"""
import argparse
import csv
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

SINK_PORT = 9100
HOLD_PORT = 9101
HTTP_PORT = 8081
UDP_PORT = 9001
PROC = "/proc"                  # a test points it at a fake tree
# conntrackd holds an internal and an external cache, each capped by HashLimit 131072 (R-HA-12), and glibc keeps the high-water mark. Its RSS therefore steps up
# as the table fills (a standby that takes a 100k-flow bulk sync after a failover cycle) and plateaus at a bound, so a percentage against a warm-up sample
# reads a bounded fill as a leak (runs 647 and 656: +9.6 % and +23 % at the last sample, which fell just after a STOP->BACKUP bulk sync, 160k flows peak).
# A leak shows as a crossing of this ceiling: ~52 MB base (measured with an empty table) + 2 caches x 131072 entries x ~0.4 kB, rounded up.
RSS_CEILING_KB = {"conntrackd": 160 * 1024}
ROOT = ""                       # a test points it at a fake tree (the disk columns)
# Disk (owner, 2026-12-21: "We do want to sample disk usage"): the file systems' use and inodes, and the size of the directories dmzd and its
# daemons write. DISK_DIRS: column -> (path, the daily growth that is a problem in kB, or None for information only). /run is memory (tmpfs).
DISK_FS = {"root": "/", "var": "/var", "run": "/run"}
DISK_DIRS = {
    "dmz_state": ("/var/lib/dmz", 100 * 1024),
    "dmz_etc": ("/etc/dmz", 100 * 1024),
    "kea": ("/var/lib/kea", 100 * 1024),
    "dmz_run": ("/run/dmz", 10 * 1024),
    "journal": ("/var/log/journal", None),        # journald caps itself (SystemMaxUse): information
    "journal_run": ("/run/log/journal", None),
}
DISK_FS_RUN_PER_DAY_KB = 10 * 1024                # /run as a whole, the same bound as /run/dmz
DISK_FREE_MIN_PCT = 5.0
# conntrackd forks a short-lived copy of itself for some requests; the copy shares its parent's pages, so adding both reads one cache as two
# (run 1816: 204612 kB and 35 descriptors in one sample, 103312 kB and 17 before and after). Only the parent is sampled.
FORKING = ("conntrackd",)
WATCH = ("dmzd", "dmz-ha-guard", "dnsdist", "kea-dhcp4", "kresd", "knotd", "keepalived", "conntrackd", "bird", "dmzd-witness")


# ------------------------------------------------------------------ servers
class _Sink(socketserver.BaseRequestHandler):
    """Reads and discards until the peer closes (tcp/9100): the receiving end of bulk transfers."""

    def handle(self):
        try:
            while self.request.recv(65536):
                pass
        except OSError:
            pass


class _Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 4096


class _HoldSrv:
    """tcp/9101 as one selector loop (15000 connections as 15000 threads starved the box in run 31): echoes what it reads, closes with the peer."""

    def __init__(self, bind, port):
        import selectors
        self.sel = selectors.DefaultSelector()
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind((bind, port))
        self.ls.listen(4096)
        self.ls.setblocking(False)
        self.sel.register(self.ls, selectors.EVENT_READ)
        self.stopped = threading.Event()

    def serve_forever(self):
        try:
            import resource
            hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        except (ValueError, OSError, ImportError):
            pass
        while not self.stopped.is_set():
            for key, _ in self.sel.select(timeout=0.5):
                c = key.fileobj
                if c is self.ls:
                    for _ in range(256):
                        try:
                            n, _a = self.ls.accept()
                        except OSError:
                            break
                        n.setblocking(False)
                        self.sel.register(n, 1)
                    continue
                try:
                    b = c.recv(4096)
                    if b:
                        c.send(b)
                        continue
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    pass
                self.sel.unregister(c)
                c.close()

    def shutdown(self):
        self.stopped.set()

    def server_close(self):
        self.ls.close()


def serve(bind="0.0.0.0", sink=SINK_PORT, hold=HOLD_PORT):
    """-> the two servers (already serving in threads)."""
    out = []
    for port, h in ((sink, _Sink), (hold, None)):
        s = _Srv((bind, port), h) if h else _HoldSrv(bind, port)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        out.append(s)
    return out


# ------------------------------------------------------------------ load
class Counter:
    def __init__(self):
        self.lock = threading.Lock()
        self.ok = self.fail = 0
        self.lat = []
        self.kinds = {}

    def add(self, ok, dt=None, kind=None):
        with self.lock:
            if ok:
                self.ok += 1
                if dt is not None and len(self.lat) < 200000:
                    self.lat.append(dt)
            else:
                self.fail += 1
                if kind:
                    self.kinds[kind] = self.kinds.get(kind, 0) + 1

    def summary(self):
        with self.lock:
            lat = sorted(self.lat)
            p = lambda q: round(lat[min(len(lat) - 1, int(len(lat) * q))] * 1000, 1) if lat else None  # noqa: E731
            tot = self.ok + self.fail
            out = {"ok": self.ok, "fail": self.fail, "loss_pct": round(100.0 * self.fail / tot, 3) if tot else None,
                    "p50_ms": p(0.5), "p99_ms": p(0.99)}
            if self.kinds:
                out["fail_kinds"] = dict(sorted(self.kinds.items(), key=lambda kv: -kv[1]))
            return out


def _paced(stop, rate, fn, workers):
    """`workers` threads, together about `rate` calls a second until `stop` is set."""
    per = max(rate / workers, 0.01)

    def loop():
        nxt = time.monotonic()
        while not stop.is_set():
            fn()
            nxt += 1.0 / per
            d = nxt - time.monotonic()
            if d > 0:
                stop.wait(d)
            else:
                nxt = time.monotonic()
    ts = [threading.Thread(target=loop, daemon=True) for _ in range(workers)]
    for t in ts:
        t.start()
    return ts


def http_load(host, stop, rate=200, workers=8, port=HTTP_PORT, timeout=4):
    c = Counter()

    def one():
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=timeout) as r:
                r.read(512)
            c.add(True, time.monotonic() - t0)
        except OSError as ex:
            c.add(False, kind=fail_kind(ex, time.monotonic() - t0))
    _paced(stop, rate, one, workers)
    return c


def fail_kind(ex, dt):
    """INV-8: what an HTTP request's failure was: a timeout (the handshake or the reply lost), a reset, a refusal or the server closing early, with how long
    it took in whole seconds (a connect that needed SYN retransmits shows as 1 s, 3 s, ...)."""
    e = ex
    if isinstance(ex, urllib.error.URLError) and isinstance(getattr(ex, "reason", None), BaseException):
        e = ex.reason
    if type(e).__name__ in ("RemoteDisconnected", "BadStatusLine", "IncompleteRead"):   # RemoteDisconnected is a ConnectionResetError
        k = "closed"
    elif isinstance(e, (socket.timeout, TimeoutError)):
        k = "timeout"
    elif isinstance(e, ConnectionResetError):
        k = "reset"
    elif isinstance(e, ConnectionRefusedError):
        k = "refused"
    else:
        k = type(e).__name__
    return f"{k}@{int(dt)}s"


def udp_load(host, stop, rate=100, workers=2, port=UDP_PORT, timeout=2):
    c = Counter()

    def one():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            s.sendto(b"ping", (host, port))
            s.recv(256)
            c.add(True, time.monotonic() - t0)
        except OSError:
            c.add(False)
        finally:
            s.close()
    _paced(stop, rate, one, workers)
    return c


class Holders:
    """`count` long-lived TCP connections to the hold server, one selector loop for all of them: every `period` s each sends a byte and expects it
    back. A connection that breaks or does not answer within 4 periods is counted as lost (and not reopened: a connection the firewall should
    have kept is the finding)."""

    def __init__(self, host, count, stop, port=HOLD_PORT, period=5.0, silence=None):
        self.host, self.port, self.count, self.stop, self.period = host, port, count, stop, period
        # How long a connection may stay silent before it counts as lost. Default 4 periods. With failovers on the caller passes more than the
        # outage plus TCP's retransmit backoff (a held byte is resent at about +0.2 .. +12.6 s, then +25.4 s, +51 s): run 657 lost 33 095 of 50 000
        # holders to a 20 s limit after a 10 s outage although the standby had committed the state (the connections were alive).
        self.silence = silence if silence is not None else period * 4
        self.opened = self.lost = self.open_failed = 0
        self.errors = []
        self.lost_at = []                            # wall time of each loss (first 2000), so a suite can ask whether an apply or a flood caused it
        self.lock = threading.Lock()

    def _lose(self, why):
        with self.lock:
            self.lost += 1
            if len(self.lost_at) < 2000:
                self.lost_at.append(time.time())
            if len(self.errors) < 5:
                self.errors.append(why)

    def _run(self):
        import resource
        import selectors
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        except (ValueError, OSError):
            pass
        sel = selectors.DefaultSelector()
        live = {}                                    # sock -> time of the last byte seen
        pending = self.count
        next_send = time.monotonic() + self.period
        while not self.stop.is_set():
            for _ in range(min(pending, 100)):       # connect in bursts of 100 every tick (500 a second) so the SYN rate stays sane
                try:
                    c = socket.socket()
                    c.setblocking(False)
                    c.connect_ex((self.host, self.port))
                    sel.register(c, selectors.EVENT_WRITE)
                    live[c] = None
                except OSError:
                    with self.lock:
                        self.open_failed += 1
                pending -= 1
            now = time.monotonic()
            for key, ev in sel.select(timeout=0.2):
                c = key.fileobj
                if ev & selectors.EVENT_WRITE and live.get(c) is None:
                    err = c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    sel.unregister(c)
                    if err:
                        with self.lock:
                            self.open_failed += 1
                        live.pop(c, None)
                        c.close()
                        continue
                    live[c] = now
                    with self.lock:
                        self.opened += 1
                    sel.register(c, selectors.EVENT_READ)
                elif ev & selectors.EVENT_READ:
                    try:
                        d = c.recv(64)
                    except OSError as ex:
                        d, why = b"", str(ex)
                    else:
                        why = "closed by peer"
                    if d:
                        live[c] = now
                    else:
                        sel.unregister(c)
                        live.pop(c, None)
                        c.close()
                        self._lose(why)
            now = time.monotonic()
            if now >= next_send:
                next_send = now + self.period
                for c, seen in list(live.items()):
                    if seen is None:
                        continue
                    if now - seen > self.silence:
                        try:
                            sel.unregister(c)
                        except (KeyError, ValueError):
                            pass
                        live.pop(c, None)
                        c.close()
                        self._lose("no answer for %.0f s" % (now - seen))
                        continue
                    try:
                        c.send(b"h")
                    except OSError as ex:
                        try:
                            sel.unregister(c)
                        except (KeyError, ValueError):
                            pass
                        live.pop(c, None)
                        c.close()
                        self._lose(str(ex))
        for c in list(live):
            c.close()

    def start(self, ramp=None):
        threading.Thread(target=self._run, daemon=True).start()

    def summary(self):
        with self.lock:
            return {"wanted": self.count, "opened": self.opened, "open_failed": self.open_failed, "lost": self.lost, "errors": list(self.errors), "lost_at": list(self.lost_at)}


class Prober:
    """One request every `every` s to the HTTP service, with the time of each; outages() lists the gaps: [(start offset s, length s), ...]."""

    def __init__(self, host, stop, every=0.5, port=HTTP_PORT, timeout=2):
        self.host, self.port, self.every, self.timeout, self.stop = host, port, every, timeout, stop
        self.records = []
        self.t0 = time.time()

    def _run(self):
        while not self.stop.is_set():
            t = time.time()
            try:
                with urllib.request.urlopen(f"http://{self.host}:{self.port}/", timeout=self.timeout) as r:
                    r.read(256)
                self.records.append((t, True))
            except OSError:
                self.records.append((t, False))
            self.stop.wait(max(0, self.every - (time.time() - t)))

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def outages(self, min_gap=1.0):
        out, start, last_ok = [], None, None
        for t, ok in self.records:
            if ok:
                if start is not None and t - start >= min_gap:
                    out.append((start - self.t0, t - start))
                start, last_ok = None, t
            elif start is None:
                start = last_ok if last_ok is not None else t
        return out


def churn(host, stop, per_second=200, port=HOLD_PORT):
    """Short connections opened and closed as fast as asked: the conntrack table's turnover."""
    c = Counter()

    def one():
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.sendall(b"c")
            s.recv(1)
            s.close()
            c.add(True)
        except OSError:
            c.add(False)
    _paced(stop, per_second, one, 8)
    return c


def iperf(host, seconds=20, streams=1, reverse=False, udp_mbit=None, port=5201, prefix=()):
    """-> {"gbit": .., "retrans": .., "error": ..} from one iperf3 client run (the server runs on the far end, `iperf3 -s`)."""
    cmd = list(prefix) + ["iperf3", "-c", host, "-p", str(port), "-t", str(seconds), "-P", str(streams), "-J"]
    if reverse:
        cmd.append("-R")
    if udp_mbit:
        cmd += ["-u", "-b", f"{udp_mbit}M"]
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 30)
        j = json.loads(cp.stdout or "{}")
    except (subprocess.TimeoutExpired, ValueError, FileNotFoundError) as ex:
        return {"gbit": None, "retrans": None, "error": str(ex)}
    if "error" in j:
        return {"gbit": None, "retrans": None, "error": j["error"]}
    end = j.get("end", {})
    side = end.get("sum_received") or end.get("sum") or {}
    sent = end.get("sum_sent") or {}
    return {"gbit": round(side.get("bits_per_second", 0) / 1e9, 3), "retrans": sent.get("retransmits"),
            "lost_pct": side.get("lost_percent"), "error": None}


# ------------------------------------------------------------------ sampling
def _proc_table():
    """{comm: [pid, ...]} for the watched daemons."""
    out = {}
    for pid in os.listdir(PROC):
        if not pid.isdigit():
            continue
        try:
            with open(f"{PROC}/{pid}/comm") as fh:
                comm = fh.read().strip()
        except OSError:
            continue
        if comm in WATCH:
            out.setdefault(comm, []).append(int(pid))
    for name in FORKING:
        pids = out.get(name, [])
        out[name] = [p for p in pids if _rss_kb(p, ("PPid",)) not in pids] or pids
    return out


def _rss_kb(pid, keys=("VmRSS",)):
    """The sum of the named /proc/PID/status fields (memory in kB; PPid as it is)."""
    n = 0
    try:
        with open(f"{PROC}/{pid}/status") as fh:
            for ln in fh:
                k, _, v = ln.partition(":")
                if k in keys:
                    n += int(v.split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return n


# Private memory: anonymous and shared-memory pages, without file-backed ones. Run 950 (torture, hosta): kresd's RSS grew 17188 to 20040 kB under
# the DNS abuse load; Knot Resolver's cache is an LMDB file mapped into the process, so cache pages it touches count in VmRSS, bounded by the cache
# size and reclaimable. A leak is in the anonymous or shared-memory pages, so the growth verdict reads those when the samples have them.
PRIV_KEYS = ("RssAnon", "RssShmem")


def _fds(pid):
    try:
        return len(os.listdir(f"{PROC}/{pid}/fd"))
    except OSError:
        return 0


def _cpu_thr(pid):
    """-> (utime+stime in clock ticks, thread count) from /proc/<pid>/stat; (0, 0) when the process is gone."""
    try:
        with open(f"{PROC}/{pid}/stat") as fh:
            f = fh.read().rsplit(")", 1)[1].split()          # after the comm, which may hold spaces: f[0] is the state (field 3)
        return int(f[11]) + int(f[12]), int(f[17])
    except (OSError, IndexError, ValueError):
        return 0, 0


def _net_bytes():
    """-> (rx, tx) byte totals of every NIC but lo, from /proc/net/dev; (None, None) when unreadable."""
    rx = tx = 0
    try:
        with open(f"{PROC}/net/dev") as fh:
            for ln in list(fh)[2:]:
                name, _, rest = ln.partition(":")
                if name.strip() == "lo" or not rest:
                    continue
                f = rest.split()
                rx += int(f[0])
                tx += int(f[8])
    except (OSError, IndexError, ValueError):
        return None, None
    return rx, tx


def _read_int(path):
    try:
        with open(path) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def _meminfo():
    d = {}
    with open(f"{PROC}/meminfo") as fh:
        for ln in fh:
            k, v = ln.split(":", 1)
            d[k] = int(v.split()[0])
    return d


def _du_kb(path):
    """The space a directory tree takes (allocated blocks, kB), not crossing into another file system; "" when it does not exist."""
    try:
        top = os.lstat(path)
    except OSError:
        return ""
    total = top.st_blocks * 512
    for d, dirs, files in os.walk(path, onerror=lambda e: None):
        for n in dirs + files:
            try:
                st = os.lstat(os.path.join(d, n))
            except OSError:
                continue
            if st.st_dev != top.st_dev:
                if n in dirs:
                    dirs.remove(n)
                continue
            total += st.st_blocks * 512
    return total // 1024


def disk_once():
    """The disk columns of one row: per file system used and free kB and used inodes; per directory of DISK_DIRS its size in kB."""
    row = {}
    for k, mnt in DISK_FS.items():
        try:
            v = os.statvfs(ROOT + mnt)
            row[f"fs_{k}_used_kb"] = (v.f_blocks - v.f_bfree) * v.f_frsize // 1024
            row[f"fs_{k}_free_kb"] = v.f_bavail * v.f_frsize // 1024
            row[f"fs_{k}_inodes_used"] = v.f_files - v.f_ffree
        except OSError:
            row[f"fs_{k}_used_kb"] = row[f"fs_{k}_free_kb"] = row[f"fs_{k}_inodes_used"] = ""
    for k, (path, _) in DISK_DIRS.items():
        row[f"du_{k}_kb"] = _du_kb(ROOT + path)
    return row


def sample_once(ha_state=None, nft_size=None):
    """One CSV row: time, per-daemon RSS (kB), fds, cumulative CPU ticks and threads, loadavg, NIC byte totals, memory, conntrack, optional HA state and the nft ruleset size."""
    row = {"t": round(time.time(), 1)}
    procs = _proc_table()
    for name in WATCH:
        pids = procs.get(name, [])
        row[f"rss_{name}"] = sum(_rss_kb(p) for p in pids)
        row[f"priv_{name}"] = sum(_rss_kb(p, PRIV_KEYS) for p in pids)
        row[f"fd_{name}"] = sum(_fds(p) for p in pids)
        ct = [_cpu_thr(p) for p in pids]
        row[f"cpu_{name}"] = sum(c for c, _ in ct)           # cumulative clock ticks (utime+stime), the report turns the slope into CPU %
        row[f"thr_{name}"] = sum(n for _, n in ct)
    m = _meminfo()
    row["mem_avail_kb"] = m.get("MemAvailable")
    row["swap_used_kb"] = m.get("SwapTotal", 0) - m.get("SwapFree", 0)
    row["ct_count"] = _read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    row["ct_max"] = _read_int("/proc/sys/net/netfilter/nf_conntrack_max")
    try:
        with open(f"{PROC}/loadavg") as fh:
            row["load1"] = float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        row["load1"] = ""
    rx, tx = _net_bytes()
    row["net_rx_bytes"] = "" if rx is None else rx
    row["net_tx_bytes"] = "" if tx is None else tx
    row["ha_state"] = ha_state() if ha_state else ""
    row["nft_bytes"] = nft_size() if nft_size else ""
    row.update(disk_once())
    return row


def sample(out, seconds, every=30, ha_state=None, nft_size=None, stop=None):
    """Append a row every `every` s for `seconds` (or until `stop`); the header is written once. -> the number of rows."""
    stop = stop or threading.Event()
    end = time.monotonic() + seconds
    n = 0
    new = not os.path.exists(out)
    with open(out, "a", newline="") as fh:
        w = None
        while not stop.is_set() and time.monotonic() < end:
            row = sample_once(ha_state, nft_size)
            if w is None:
                w = csv.DictWriter(fh, fieldnames=list(row))
                if new:
                    w.writeheader()
            w.writerow(row)
            fh.flush()
            n += 1
            stop.wait(every)
    return n


def floor_rises(vals):
    """A leak raises the low point: the smallest sample of the last third is above every earlier one. A Go daemon steps between heap levels under
    load and comes back down, and a restart (samples 0 while it is down) starts again: neither is growth (run 1638, dmz-ha-guard)."""
    v = [x for x in vals if x > 0]
    k = max(1, len(v) // 3)
    return len(v) > k and min(v[-k:]) > max(v[:-k])


def judge(path, first_min=15, rss_growth_pct=5.0, rss_growth_abs_kb=2048):
    """Soak verdicts from a sample CSV (docs/ci/TESTING.md): RSS growth of every watched daemon after the first `first_min` minutes (over `rss_growth_pct` and over `rss_growth_abs_kb`), fd growth, memory low
    point, conntrack peak, HA state changes. -> {"rows", "minutes", "rss": {name: {"first","last","growth_pct"}}, ..., "problems": [..]}"""
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    if len(rows) < 3:
        return {"rows": len(rows), "problems": ["fewer than 3 samples"]}
    t0 = float(rows[0]["t"])
    steady = [r for r in rows if float(r["t"]) - t0 >= first_min * 60] or rows[len(rows) // 2:]
    res = {"rows": len(rows), "minutes": round((float(rows[-1]["t"]) - t0) / 60, 1), "rss": {}, "fd": {}, "problems": []}
    for name in WATCH:
        a = [int(r[f"rss_{name}"] or 0) for r in steady]
        if not a or max(a) == 0:
            continue
        first, last = a[0], a[-1]
        g = round(100.0 * (last - first) / first, 2) if first else 0.0
        res["rss"][name] = {"first_kb": first, "last_kb": last, "growth_pct": g}
        pv = [int(r.get(f"priv_{name}") or 0) for r in steady]
        if max(pv, default=0) > 0:                                         # samples with private memory (PRIV_KEYS): judge growth on it
            pf, pl = pv[0], pv[-1]
            pg = round(100.0 * (pl - pf) / pf, 2) if pf else 0.0
            res["rss"][name].update(priv_first_kb=pf, priv_last_kb=pl, priv_growth_pct=pg)
            what, gf, gl, gg = "private memory (anon+shmem)", pf, pl, pg
        else:
            what, gf, gl, gg = "RSS", first, last, g
        if name in RSS_CEILING_KB:
            if max(a) > RSS_CEILING_KB[name]:
                res["problems"].append(f"{name} RSS reached {max(a)} kB, over its bound {RSS_CEILING_KB[name]} kB (a cache capped by HashLimit)")
        elif gg > rss_growth_pct and gl - gf > rss_growth_abs_kb and floor_rises(pv if what.startswith("private") else a):
            # a small process (conntrackd's cache) may grow a little without leaking (the absolute allowance)
            res["problems"].append(f"{name} {what} grew {gg}% after the first {first_min} min ({gf} to {gl} kB)")
        f = [int(r[f"fd_{name}"] or 0) for r in steady]
        res["fd"][name] = {"first": f[0], "last": f[-1], "max": max(f)}
        if f[-1] > f[0] * 1.2 + 20:
            res["problems"].append(f"{name} open fds grew from {f[0]} to {f[-1]}")
    if not res["rss"]:
        res["problems"].append("no watched daemon was running in the steady window (the verdict would be vacuous)")
    avail = [int(r["mem_avail_kb"] or 0) for r in rows]
    res["mem_avail_min_mb"] = round(min(avail) / 1024)
    ct = [int(r["ct_count"] or 0) for r in rows if r["ct_count"]]
    res["ct_peak"] = max(ct) if ct else None
    ctmax = [int(r["ct_max"]) for r in rows if r["ct_max"]]
    if ct and ctmax and max(ct) > 0.9 * ctmax[0]:
        res["problems"].append(f"conntrack peaked at {max(ct)} of {ctmax[0]}")
    states = [r["ha_state"] for r in rows if r["ha_state"]]
    res["ha_changes"] = sum(1 for a, b in zip(states, states[1:]) if a != b)
    res["swap_max_mb"] = round(max(int(r["swap_used_kb"] or 0) for r in rows) / 1024)
    return res


def judge_disk(path, first_min=15):
    """Disk verdicts from a sample CSV: a directory of DISK_DIRS with a bound, or /run as a whole, whose low point keeps rising (floor_rises, as
    a leak's) at a pace over its daily bound after the warm-up; a file system under DISK_FREE_MIN_PCT free. The journal is information.
    -> {"disk": {column: {"first_kb", "last_kb", "per_day_kb"}}, "fs": {...}, "problems": [..]}; an old CSV without the columns gives none."""
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    res = {"disk": {}, "fs": {}, "problems": []}
    if len(rows) < 3:
        return res
    t0 = float(rows[0]["t"])
    steady = [r for r in rows if float(r["t"]) - t0 >= first_min * 60] or rows[len(rows) // 2:]

    def series(col):
        return [int(r[col]) for r in steady if (r.get(col) or "").strip() not in ("",)]

    def check(name, col, bound):
        v = series(col)
        if len(v) < 3:
            return
        mins = (float(steady[-1]["t"]) - float(steady[0]["t"])) / 60
        per_day = round((v[-1] - v[0]) * 1440 / mins) if mins > 0 else 0
        res["disk"][name] = {"first_kb": v[0], "last_kb": v[-1], "per_day_kb": per_day}
        if bound is not None and per_day > bound and floor_rises(v):
            res["problems"].append(f"{name} grew {v[-1] - v[0]} kB in {round(mins)} min ({per_day} kB a day, over {bound}) and does not come back down")

    for k, (p, bound) in DISK_DIRS.items():
        check(f"{k} ({p})", f"du_{k}_kb", bound)
    check("/run", "fs_run_used_kb", DISK_FS_RUN_PER_DAY_KB)
    for k, mnt in DISK_FS.items():
        used, free = series(f"fs_{k}_used_kb"), series(f"fs_{k}_free_kb")
        if not used or not free:
            continue
        low = min(100.0 * f / (u + f) for u, f in zip(used, free) if u + f > 0)
        res["fs"][mnt] = {"used_kb": used[-1], "free_kb": free[-1], "lowest_free_pct": round(low, 1), "inodes_used": series(f"fs_{k}_inodes_used")[-1:]}
        if low < DISK_FREE_MIN_PCT:
            res["problems"].append(f"{mnt} fell to {round(low, 1)} % free")
    return res


# ------------------------------------------------------------------ cli
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--bind", default="0.0.0.0")
    ld = sub.add_parser("load")
    ld.add_argument("--host", required=True)
    ld.add_argument("--seconds", type=int, default=60)
    ld.add_argument("--http-rate", type=int, default=200)
    ld.add_argument("--udp-rate", type=int, default=100)
    ld.add_argument("--holders", type=int, default=20)
    ld.add_argument("--silence", type=float, default=None, help="seconds a held connection may stay silent before it counts as lost (default 4 periods = 20)")
    ld.add_argument("--churn", type=int, default=0)
    ld.add_argument("--probe", action="store_true", help="also run the outage prober")
    sm = sub.add_parser("sample")
    sm.add_argument("--out", required=True)
    sm.add_argument("--seconds", type=int, default=60)
    sm.add_argument("--every", type=int, default=30)
    jd = sub.add_parser("judge")
    jd.add_argument("file")
    jd.add_argument("--first-min", type=int, default=15)
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        serve(a.bind)
        print(f"stress: sink tcp/{SINK_PORT}, hold tcp/{HOLD_PORT} on {a.bind}", flush=True)
        while True:
            time.sleep(3600)
    if a.cmd == "load":
        stop = threading.Event()
        h = http_load(a.host, stop, a.http_rate)
        u = udp_load(a.host, stop, a.udp_rate)
        ho = Holders(a.host, a.holders, stop, silence=a.silence)
        ho.start()
        ch = churn(a.host, stop, a.churn) if a.churn else None
        pr = Prober(a.host, stop)
        if a.probe:
            pr.start()
        time.sleep(a.seconds)
        stop.set()
        time.sleep(0.5)
        print(json.dumps({"http": h.summary(), "udp": u.summary(), "holders": ho.summary(), "churn": ch.summary() if ch else None,
                          "probe": {"n": len(pr.records), "outages": pr.outages()}}))
        return 0
    if a.cmd == "sample":
        print(json.dumps({"rows": sample(a.out, a.seconds, a.every)}))
        return 0
    print(json.dumps(judge(a.file, a.first_min), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())


# INV-8 (rig-1 runs 1662, 1663): HTTP through the pair lost 0.7 % of new connections with no failover and no log line; the forward chain drops
# `ct state invalid` without a counter. These read the kernel's own counters so a run can say where the packets went: conntrack's per-CPU
# statistics, softnet drops and squeezes, and each interface's receive and transmit drops.
def parse_conntrack_stats(text):
    """`conntrack -S` -> the per-CPU counters summed: {"invalid": n, "insert_failed": n, "drop": n, "early_drop": n, ...}."""
    out = {}
    for ln in text.splitlines():
        for k, v in re.findall(r"(\w+)=(\d+)", ln):
            if k != "cpu":
                out[k] = out.get(k, 0) + int(v)
    return out


def parse_softnet(text):
    """/proc/net/softnet_stat (hex columns: processed, dropped, time_squeeze per CPU) -> {"softnet_dropped": n, "softnet_squeezed": n}."""
    d = q = 0
    for ln in text.splitlines():
        f = ln.split()
        if len(f) >= 3:
            d += int(f[1], 16)
            q += int(f[2], 16)
    return {"softnet_dropped": d, "softnet_squeezed": q}


def parse_link_drops(js):
    """`ip -s -j link` -> {"<iface>.rx_dropped": n, "<iface>.tx_dropped": n} (lo left out)."""
    out = {}
    for l in json.loads(js or "[]"):
        n = l.get("ifname")
        st = l.get("stats64") or l.get("stats") or {}
        if not n or n == "lo":
            continue
        out[n + ".rx_dropped"] = (st.get("rx") or {}).get("dropped", 0)
        out[n + ".tx_dropped"] = (st.get("tx") or {}).get("dropped", 0)
    return out


def parse_conntrackd_stats(out):
    """INV-8: `conntrackd -s` as flat counters, {"<section>/<name>": n, "<section>/<name>.failed": m}. A section is a line ending in a colon with no
    number ("external inject:", "UDP traffic (active device=ha0):"); the device part of a section name is dropped so both nodes read alike."""
    res, sec = {}, ""
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if ln.endswith(":") and not re.search(r"\d+\s*$", ln[:-1]):
            sec = re.sub(r"\s*\(.*\)", "", ln[:-1]).strip()
            continue
        for name, num in re.findall(r"([A-Za-z][A-Za-z /_-]*?):\s*(\d+)", ln):
            name = name.strip()
            key = f"{sec}/{name}" if name != "failed" else None
            if key is None:
                prev = [k for k in res if k.startswith(sec + "/") and not k.endswith(".failed")]
                if prev:
                    res[prev[-1] + ".failed"] = int(num)
                continue
            res[key] = int(num)
    return res


def counter_delta(before, after):
    """The counters that rose, {name: rise}; a counter that fell (a reset) counts from zero."""
    out = {}
    for k, v in after.items():
        b = before.get(k, 0)
        r = v - b if v >= b else v
        if r:
            out[k] = r
    return dict(sorted(out.items()))
