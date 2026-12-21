# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/stress.py on loopback: servers, load counters, holders, sampler and the soak verdicts."""
import csv
import http.server
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))
import stress  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class Load(unittest.TestCase):
    def test_http_and_holders_against_local_servers(self):
        sink, hold = free_port(), free_port()
        srvs = stress.serve("127.0.0.1", sink, hold)
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        stop = threading.Event()
        h = stress.http_load("127.0.0.1", stop, rate=100, workers=4, port=web.server_address[1])
        ho = stress.Holders("127.0.0.1", 10, stop, port=hold, period=0.2)
        ho.start(ramp=0)
        ch = stress.churn("127.0.0.1", stop, 50, port=hold)
        time.sleep(1.5)
        stop.set()
        time.sleep(0.4)
        hs = h.summary()
        self.assertGreater(hs["ok"], 20)
        self.assertEqual(hs["fail"], 0)
        self.assertEqual(ho.summary()["opened"], 10)
        self.assertEqual(ho.summary()["lost"], 0)
        self.assertEqual(ch.summary()["fail"], 0)
        for s in srvs:
            s.shutdown()
        web.shutdown()

    def _stalled_run(self, silence):
        """An echo server that goes quiet for 1.5 s (a failover's outage plus TCP backoff) and answers again; returns the holders' summary."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        quiet_until = time.monotonic() + 1.0
        conns = []

        def serve():
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conns.append(srv.accept()[0])
                except OSError:
                    pass
                if time.monotonic() > quiet_until + 1.5:
                    for c in conns:
                        c.setblocking(False)
                        try:
                            d = c.recv(64)
                            if d:
                                c.send(d)
                        except OSError:
                            pass
        stop = threading.Event()
        threading.Thread(target=serve, daemon=True).start()
        ho = stress.Holders("127.0.0.1", 3, stop, port=srv.getsockname()[1], period=0.2, silence=silence)
        ho.start(ramp=0)
        time.sleep(4.0)
        stop.set()
        time.sleep(0.4)
        srv.close()
        return ho.summary()

    def test_holders_silence_limit_RHA14_failover_outage(self):
        # Run 657: a silent-too-long connection is "lost" only past the caller's limit; the default (4 periods) is the old behaviour.
        self.assertEqual(self._stalled_run(None)["lost"], 3)
        self.assertEqual(self._stalled_run(10.0)["lost"], 0)

    def test_a_dead_target_counts_as_loss(self):
        stop = threading.Event()
        h = stress.http_load("127.0.0.1", stop, rate=50, workers=2, port=free_port(), timeout=0.5)
        time.sleep(0.6)
        stop.set()
        self.assertGreater(h.summary()["fail"], 0)
        self.assertEqual(h.summary()["ok"], 0)


class Probe(unittest.TestCase):
    def test_prober_finds_an_outage_gap(self):
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = web.server_address[1]
        threading.Thread(target=web.serve_forever, daemon=True).start()
        stop = threading.Event()
        p = stress.Prober("127.0.0.1", stop, every=0.1, port=port, timeout=0.3)
        p.start()
        time.sleep(0.6)
        web.shutdown()
        web.server_close()
        time.sleep(1.5)
        web2 = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=web2.serve_forever, daemon=True).start()
        time.sleep(0.8)
        stop.set()
        web2.shutdown()
        gaps = p.outages(min_gap=0.5)
        self.assertEqual(len(gaps), 1, p.records)
        self.assertGreater(gaps[0][1], 1.0)

    def test_two_thousand_holders(self):
        hold = free_port()
        srvs = stress.serve("127.0.0.1", free_port(), hold)
        stop = threading.Event()
        ho = stress.Holders("127.0.0.1", 2000, stop, port=hold, period=0.5)
        ho.start()
        time.sleep(4)
        stop.set()
        s = ho.summary()
        self.assertEqual(s["opened"], 2000, s)
        self.assertEqual(s["lost"], 0, s)
        for x in srvs:
            x.shutdown()


def _after_rows(path, n):
    """A stop event that is set once `path` holds a header and n rows (checked in a thread, so the sampler ends as soon as it has them)."""
    ev = threading.Event()

    def watch():
        while not ev.is_set():
            try:
                with open(path) as fh:
                    if sum(1 for _ in fh) >= n + 1:
                        ev.set()
                        return
            except OSError:
                pass
            time.sleep(0.05)

    threading.Thread(target=watch, daemon=True).start()
    return ev


class Sampling(unittest.TestCase):
    def test_sample_and_judge(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.csv")
        # at least two rows, not a count per second: one sample scans all of /proc and took over 1 s on a busy CI runner (run 774)
        self.assertGreaterEqual(stress.sample(p, 30.0, every=0.2, ha_state=lambda: "MASTER", stop=_after_rows(p, 2)), 2)
        with open(p, newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertIn("rss_dmzd", rows[0])
        self.assertEqual(rows[0]["ha_state"], "MASTER")
        self.assertIsNotNone(stress.judge(p, first_min=0)["rows"])

    def test_sample_once_records_cpu_threads_load_and_nic_bytes_from_a_fake_proc(self):
        d = tempfile.mkdtemp()

        def w(rel, text):
            f = os.path.join(d, rel)
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, "w") as fh:
                fh.write(text)
        stat = "%d (dm zd) S 1 1 1 0 -1 4194560 100 0 0 0 %d %d 0 0 20 0 %d 0 5 1000 100 18446744073709551615"
        for pid, ut, st, thr in ((10, 100, 20, 7), (11, 5, 5, 3)):
            w(f"{pid}/comm", "dmzd\n")
            w(f"{pid}/status", "Name:\tdmzd\nVmRSS:\t   2000 kB\n")
            w(f"{pid}/stat", stat % (pid, ut, st, thr))
        w("12/comm", "bash\n")
        w("meminfo", "MemAvailable: 1000 kB\nSwapTotal: 10 kB\nSwapFree: 10 kB\n")
        w("loadavg", "0.42 0.30 0.20 1/100 999\n")
        w("net/dev", "Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n"
                     "  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n  eth1: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n")
        old = stress.PROC
        stress.PROC = d
        try:
            r = stress.sample_once()
        finally:
            stress.PROC = old
        self.assertEqual(r["cpu_dmzd"], 100 + 20 + 5 + 5)
        self.assertEqual(r["thr_dmzd"], 10)
        self.assertEqual(r["rss_dmzd"], 4000)
        self.assertEqual(r["cpu_bird"], 0)
        self.assertEqual(r["load1"], 0.42)
        self.assertEqual((r["net_rx_bytes"], r["net_tx_bytes"]), (1010, 2020))

    def test_judge_flags_growth_and_ha_flaps(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "g.csv")
        cols = ["t", "mem_avail_kb", "swap_used_kb", "ct_count", "ct_max", "ha_state", "nft_bytes"] + \
               [f"{k}_{n}" for n in stress.WATCH for k in ("rss", "fd")]
        with open(p, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for i in range(10):
                r = {c: 0 for c in cols}
                r.update(t=1000 + i * 600, mem_avail_kb=500000, ct_count=100, ct_max=65536, ha_state="MASTER" if i < 5 else "BACKUP",
                         rss_dmzd=10000 + i * 1000, fd_dmzd=20)
                w.writerow(r)
        j = stress.judge(p, first_min=15)
        self.assertTrue(any("dmzd RSS grew" in x for x in j["problems"]), j)
        self.assertEqual(j["ha_changes"], 1)

    def test_a_small_daemon_may_grow_within_the_absolute_allowance(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "c.csv")
        cols = ["t", "mem_avail_kb", "swap_used_kb", "ct_count", "ct_max", "ha_state", "nft_bytes"] + \
               [f"{k}_{n}" for n in stress.WATCH for k in ("rss", "fd")]
        with open(p, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for i in range(10):
                r = {c: 0 for c in cols}
                r.update(t=1000 + i * 600, mem_avail_kb=500000, rss_conntrackd=15000 + i * 180, fd_conntrackd=5)
                w.writerow(r)
        self.assertEqual(stress.judge(p, first_min=15)["problems"], [])

    def _csv_kresd(self, rss, priv):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "k.csv")
        cols = ["t", "mem_avail_kb", "swap_used_kb", "ct_count", "ct_max", "ha_state", "nft_bytes"] + \
               [f"{k}_{n}" for n in stress.WATCH for k in ("rss", "priv", "fd")]
        with open(p, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for i, (a, b) in enumerate(zip(rss, priv)):
                r = {c: 0 for c in cols}
                r.update(t=1000 + i * 600, mem_avail_kb=500000, rss_kresd=a, priv_kresd=b, fd_kresd=30)
                w.writerow(r)
        return stress.judge(p, first_min=15)

    def test_mapped_cache_pages_are_not_a_leak_run_950(self):
        # run 950 hosta: kresd VmRSS 17188 to 20040 kB (the LMDB cache warming); its private memory flat
        j = self._csv_kresd([17188 + i * 317 for i in range(10)], [9000] * 10)
        self.assertEqual(j["problems"], [], j)
        self.assertEqual(j["rss"]["kresd"]["priv_growth_pct"], 0.0)

    def test_private_memory_growth_is_a_leak(self):
        j = self._csv_kresd([17188 + i * 317 for i in range(10)], [9000 + i * 400 for i in range(10)])
        self.assertTrue(any("kresd private memory (anon+shmem) grew" in x for x in j["problems"]), j)

    def test_a_level_seen_before_is_not_growth_run_1638(self):
        # run 1638 hostb (shared torture): dmz-ha-guard's private memory steps between 10.3 and 12.4 MB under load, back down twice, is 0
        # while the guard restarts and returns to 12.3 MB at once; the last sample was on a high step: not a leak
        priv = [10352, 9900, 12400, 12200, 12400, 10300, 9700, 11600, 12400, 9700, 10300, 9800, 12400, 12400, 12400, 12400, 11900, 0, 11300,
                12300, 12300, 12408]
        j = self._csv_kresd([20000] * 3 + [20000] * len(priv), [10300] * 3 + priv)
        self.assertEqual(j["problems"], [], j)

    # disk (owner, 2026-12-21: "We do want to sample disk usage")
    def _csv_disk(self, dmz_run, journal=None, run_free=500000):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "disk.csv")
        cols = ["t", "fs_run_used_kb", "fs_run_free_kb", "du_dmz_run_kb", "du_journal_kb"]
        with open(p, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for i, v in enumerate(dmz_run):
                w.writerow({"t": 1000 + i * 600, "fs_run_used_kb": 8000 + v, "fs_run_free_kb": run_free, "du_dmz_run_kb": v,
                            "du_journal_kb": (journal or [0] * len(dmz_run))[i]})
        return stress.judge_disk(p, first_min=15)

    def test_disk_a_dmz_directory_that_keeps_growing_is_a_problem(self):
        j = self._csv_disk([100 + i * 200 for i in range(13)])                 # 200 kB every 10 min: 28 MB a day
        self.assertTrue(any(x.startswith("dmz_run (/run/dmz) grew") for x in j["problems"]), j)
        self.assertTrue(any(x.startswith("/run grew") for x in j["problems"]), j)

    def test_disk_a_level_seen_before_and_the_journal_are_not(self):
        # a log rotated back down is not growth; the journal grows by design (journald caps it) and is information only
        j = self._csv_disk([100, 900, 1800, 200, 900, 1800, 150, 900, 1800, 200, 900, 1700, 300], journal=[i * 100000 for i in range(13)])
        self.assertEqual(j["problems"], [], j)
        self.assertGreater(j["disk"]["journal (/var/log/journal)"]["per_day_kb"], 0)

    def test_disk_a_file_system_nearly_full_is_a_problem(self):
        j = self._csv_disk([100] * 13, run_free=100)
        self.assertTrue(any("/run fell to" in x for x in j["problems"]), j)

    def test_disk_an_old_csv_without_disk_columns_has_no_verdict(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "old.csv")
        with open(p, "w") as fh:
            fh.write("t,mem_avail_kb\n" + "".join(f"{1000 + i * 600},5\n" for i in range(5)))
        self.assertEqual(stress.judge_disk(p), {"disk": {}, "fs": {}, "problems": []})

    def test_disk_columns_from_a_fake_tree(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "run/dmz/sub"))
        with open(os.path.join(d, "run/dmz/sub/keepalived.log"), "wb") as fh:
            fh.write(b"x" * 64 * 1024)
        old = stress.ROOT
        stress.ROOT = d
        try:
            r = stress.disk_once()
        finally:
            stress.ROOT = old
        self.assertGreaterEqual(r["du_dmz_run_kb"], 64)
        self.assertEqual(r["du_dmz_state_kb"], "")                              # no /var/lib/dmz in the tree
        self.assertGreater(r["fs_run_free_kb"], 0)

    def test_a_floor_above_everything_before_is_growth(self):
        priv = [10300, 12400, 10300, 12400, 10300, 12400, 13000, 13100, 13200, 13300]
        j = self._csv_kresd([20000] * 13, [10300] * 3 + priv)
        self.assertTrue(any("kresd private memory (anon+shmem) grew" in x for x in j["problems"]), j)

    def test_private_memory_is_sampled(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "7"))
        with open(os.path.join(d, "7", "status"), "w") as fh:
            fh.write("Name:\tkresd\nVmRSS:\t 20040 kB\nRssAnon:\t 8000 kB\nRssFile:\t 11040 kB\nRssShmem:\t 1000 kB\n")
        old = stress.PROC
        stress.PROC = d
        try:
            self.assertEqual(stress._rss_kb(7), 20040)
            self.assertEqual(stress._rss_kb(7, stress.PRIV_KEYS), 9000)
        finally:
            stress.PROC = old

    def _csv_conntrackd(self, vals):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ct.csv")
        cols = ["t", "mem_avail_kb", "swap_used_kb", "ct_count", "ct_max", "ha_state", "nft_bytes"] + \
               [f"{k}_{n}" for n in stress.WATCH for k in ("rss", "fd")]
        with open(p, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for i, v in enumerate(vals):
                r = {c: 0 for c in cols}
                r.update(t=1000 + i * 600, mem_avail_kb=500000, rss_conntrackd=v, fd_conntrackd=17)
                w.writerow(r)
        return stress.judge(p, first_min=15)

    def test_conntrackd_cache_fill_is_bounded_not_a_leak_runs_647_656(self):
        # run 656 hostb: 76676 kB after the warm-up, 94588 kB at the last sample (a bulk sync after a failover): 23 %, but inside the HashLimit bound
        self.assertEqual(self._csv_conntrackd([76676] * 6 + [82592] * 2 + [94588] * 2)["problems"], [])

    def test_conntrackd_over_its_bound_is_a_problem(self):
        j = self._csv_conntrackd([76676] * 6 + [170000] * 4)
        self.assertTrue(any("conntrackd RSS reached" in x for x in j["problems"]), j)

    def test_a_fork_of_conntrackd_is_not_counted_twice_run_1816(self):
        # conntrackd forks a short-lived copy of itself for some requests; it shares the parent's pages. Run 1816 (rig-sa-b) summed both: 204612 kB and
        # 35 descriptors in one sample, 103312 kB and 17 in the next. keepalived's children are processes of their own and still count.
        d = tempfile.mkdtemp()
        for pid, comm, ppid, kb in ((10, "conntrackd", 1, 103312), (11, "conntrackd", 10, 101300), (20, "keepalived", 1, 5000), (21, "keepalived", 20, 7000)):
            os.makedirs(os.path.join(d, str(pid), "fd"))
            for name, text in (("comm", comm + "\n"), ("stat", f"{pid} ({comm}) S {ppid} " + " ".join(["0"] * 48) + "\n"),
                               ("status", f"Name:\t{comm}\nPPid:\t{ppid}\nVmRSS:\t{kb} kB\nRssAnon:\t{kb - 1000} kB\n")):
                with open(os.path.join(d, str(pid), name), "w") as fh:
                    fh.write(text)
        with open(os.path.join(d, "meminfo"), "w") as fh:
            fh.write("MemAvailable: 500000 kB\n")
        old = stress.PROC
        stress.PROC = d
        try:
            r = stress.sample_once()
        finally:
            stress.PROC = old
        self.assertEqual((r["rss_conntrackd"], r["priv_conntrackd"], r["rss_keepalived"]), (103312, 102312, 12000))


if __name__ == "__main__":
    unittest.main()


class KernelCounters(unittest.TestCase):
    """INV-8: the kernel counters S records on each node, summed and differenced."""

    def test_conntrack_stats_are_summed_over_cpus(self):
        txt = ("cpu=0   \tfound=0 invalid=12 insert=0 insert_failed=1 drop=0 early_drop=0 error=0 search_restart=3\n"
               "cpu=1   \tfound=2 invalid=30 insert=0 insert_failed=0 drop=4 early_drop=0 error=0 search_restart=0\n")
        got = stress.parse_conntrack_stats(txt)
        self.assertEqual((got["invalid"], got["insert_failed"], got["drop"], got["search_restart"]), (42, 1, 4, 3))
        self.assertNotIn("cpu", got)

    def test_softnet_columns_are_hex(self):
        txt = "0000a000 00000002 0000000f 00000000\n00000100 00000001 00000001 00000000\n"
        self.assertEqual(stress.parse_softnet(txt), {"softnet_dropped": 3, "softnet_squeezed": 16})

    def test_link_drops_skip_lo(self):
        js = ('[{"ifname":"lo","stats64":{"rx":{"dropped":9},"tx":{"dropped":9}}},'
              '{"ifname":"lan0","stats64":{"rx":{"dropped":5},"tx":{"dropped":0}}}]')
        self.assertEqual(stress.parse_link_drops(js), {"lan0.rx_dropped": 5, "lan0.tx_dropped": 0})

    def test_delta_keeps_only_what_rose_and_survives_a_reset(self):
        self.assertEqual(stress.counter_delta({"invalid": 10, "drop": 4, "x": 7}, {"invalid": 25, "drop": 4, "x": 2, "new": 1}),
                         {"invalid": 15, "new": 1, "x": 2})


class FailKinds(unittest.TestCase):
    """INV-8: an HTTP failure is named by its kind and whole seconds."""

    def test_kinds(self):
        import socket as so
        import urllib.error
        import http.client
        self.assertEqual(stress.fail_kind(urllib.error.URLError(so.timeout("timed out")), 4.0), "timeout@4s")
        self.assertEqual(stress.fail_kind(urllib.error.URLError(ConnectionRefusedError()), 0.01), "refused@0s")
        self.assertEqual(stress.fail_kind(ConnectionResetError(), 1.2), "reset@1s")
        self.assertEqual(stress.fail_kind(http.client.RemoteDisconnected("x"), 0.3), "closed@0s")
        c = stress.Counter()
        c.add(False, kind="timeout@4s")
        c.add(False, kind="timeout@4s")
        c.add(True, 0.001)
        self.assertEqual(c.summary()["fail_kinds"], {"timeout@4s": 2})


class ConntrackdStats(unittest.TestCase):
    """INV-8: `conntrackd -s` read as flat counters, sections kept apart."""

    def test_sections(self):
        out = ("cache internal:\ncurrent active connections:\t 7\nconnections created:\t 9\tfailed:\t 1\n\n"
               "external inject:\nconnections created:\t 30\tfailed:\t 0\nconnections destroyed:\t 12\tfailed:\t 3\n\n"
               "UDP traffic (active device=ha0):\n  4000 Bytes sent  1 Bytes recv\n")
        got = stress.parse_conntrackd_stats(out)
        self.assertEqual(got["cache internal/current active connections"], 7)
        self.assertEqual(got["cache internal/connections created.failed"], 1)
        self.assertEqual(got["external inject/connections destroyed"], 12)
        self.assertEqual(got["external inject/connections destroyed.failed"], 3)
        self.assertNotIn("external inject/connections created.failed", [k for k, v in got.items() if v])
