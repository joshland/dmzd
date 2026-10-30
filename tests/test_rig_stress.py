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


class Sampling(unittest.TestCase):
    def test_sample_and_judge(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.csv")
        self.assertGreaterEqual(stress.sample(p, 3.0, every=0.2, ha_state=lambda: "MASTER"), 3)
        with open(p, newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertIn("rss_dmzd", rows[0])
        self.assertEqual(rows[0]["ha_state"], "MASTER")
        self.assertIsNotNone(stress.judge(p, first_min=0)["rows"])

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


if __name__ == "__main__":
    unittest.main()
