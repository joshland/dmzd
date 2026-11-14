# SPDX-License-Identifier: GPL-2.0-only
"""Phase K (tests/rig/suite_k.py): the parsers and judges, the wiring, and the lag tracker against a fake resolver. No rig needed."""
import os
import socket
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))
import dhcpstorm as S  # noqa: E402
import dnsprobe as P  # noqa: E402
import genwf  # noqa: E402
import rigcfg  # noqa: E402
import suite  # noqa: E402
import suite_k as K  # noqa: E402

STATS = """acl-drops                         0    cache-hits                        0    cache-misses                      0
downstream-timeouts               3    frontend-nxdomain               120    frontend-servfail                 0
latency-avg100                 412.5    latency0-1                      900    queries                       12345
"""
SERVERS = """#   Name                 Address                       State     Qps    Qlim Ord Wt    Queries   Drops Drate   Lat Outstanding Pools
0   resolver             127.0.0.1:5301                   up   12.0       0   1  1       1234       2   0.0   0.2           0 rec
1   spare                127.0.0.1:5302                 DOWN    0.0       0   1  1          0       0   0.0     -           0 rec
All"""
RULES = """#   Name                             Matches Rule                                       Action
0   dmz                                    9001 All                                        Lua script
1   dmz-log                                   0 All                                        Lua script
"""
LEASES = """IP             MAC                HOSTNAME    STATE    EXPIRES
192.168.18.1   02:00:5a:00:00:01  storm00001  default  in 2m59s
192.168.18.2   02:00:5a:00:00:02  -           default  in 2m58s

2 lease(s)
"""


class Parsers(unittest.TestCase):
    def test_dump_stats(self):
        s = K.parse_dump_stats(STATS)
        self.assertEqual((s["queries"], s["downstream-timeouts"], s["latency-avg100"], s["latency0-1"]), (12345, 3, 412.5, 900))
        self.assertEqual(K.stat_delta({"queries": 5}, s, "queries"), 12340)
        self.assertEqual(K.stat_delta({}, s, "queries"), 0)

    def test_servers_and_rules(self):
        sv = K.parse_servers(SERVERS)
        self.assertEqual([(x["name"], x["state"], x["queries"], x["drops"], x["lat"]) for x in sv], [("resolver", "up", 1234, 2, 0.2), ("spare", "down", 0, 0, None)])
        self.assertEqual(K.parse_rules(RULES), {"dmz": 9001, "dmz-log": 0})
        self.assertEqual(K.parse_servers("garbage"), [])

    def test_leases_pool_ha(self):
        rows = K.parse_dhcp_leases(LEASES)
        self.assertEqual([(r["ip"], r["host"]) for r in rows], [("192.168.18.1", "storm00001"), ("192.168.18.2", "")])
        self.assertEqual(len(K.storm_rows(rows)), 1)
        self.assertEqual(K.parse_pool("pool        1999/3579 addresses assigned (56%)  range a - b"), (1999, 3579))
        ha = K.parse_ha("HA          dmz-primary state=hot-standby; peer dmz-secondary state=hot-standby in-touch=true")
        self.assertEqual(ha, {"role": "dmz-primary", "state": "hot-standby", "peer_state": "hot-standby", "in_touch": True})
        self.assertIsNone(K.parse_ha("nothing"))


class Judges(unittest.TestCase):
    def summ(self, lat, rcodes=None, timeouts=0):
        from collections import namedtuple
        Sm = namedtuple("Sm", "t tag name rcode ms answers")
        samples = [Sm(0, "x", "n", "NOERROR", v, []) for v in lat] + [Sm(0, "x", "n", r, 1.0, []) for r in (rcodes or [])] + [Sm(0, "x", "n", "TIMEOUT", None, [])] * timeouts
        return P.summarize(samples)

    def test_latency_judge(self):
        ok, _ = K.judge_latency(self.summ([5.0] * 99 + [20.0]), 50)
        self.assertTrue(ok)
        self.assertFalse(K.judge_latency(self.summ([5.0] * 98 + [900.0] * 2), 50)[0])
        self.assertFalse(K.judge_latency(self.summ([5.0] * 100, ["SERVFAIL"]), 50)[0])
        self.assertFalse(K.judge_latency(self.summ([5.0] * 90, timeouts=10), 50)[0])
        self.assertFalse(K.judge_latency(self.summ([]), 50)[0])

    def test_lag_judge(self):
        self.assertTrue(K.judge_lag([1.0, 2.0, 3.0, 4.0], 0)[0])
        self.assertFalse(K.judge_lag([1.0, 2.0], 1)[0])                         # one never resolved
        self.assertFalse(K.judge_lag([1.0] * 18 + [13.0, 13.0], 0)[0])          # p95 over 12 s
        self.assertTrue(K.judge_lag([1.0] * 10 + [5.0] * 8 + [10.4, 11.0], 0)[0])   # run 319's burst: p95 10.4 s, max 11 s
        self.assertFalse(K.judge_lag([1.0, 20.0], 0)[0])                        # max over 15 s
        self.assertFalse(K.judge_lag([], 0)[0])

    def test_reload_limit(self):
        self.assertEqual(K.reload_limit(5), K.K_RELOAD_PER_10S + K.K_RELOAD_SLACK)
        self.assertEqual(K.reload_limit(35), 4 * K.K_RELOAD_PER_10S + K.K_RELOAD_SLACK)

    def test_rss_judge(self):
        probs, table = K.rss_judge({"dnsdist": 50 * 1024, "dmzd": 10 * 1024}, {"dnsdist": 60 * 1024, "dmzd": 200 * 1024, "kea-dhcp4": 1})
        self.assertEqual(len(probs), 1)
        self.assertIn("dmzd RSS grew", probs[0])
        self.assertIn("dnsdist 50->60 MiB", table)

    def test_name_ownership_and_expected_names(self):
        self.assertEqual(K.name_owner(["a", "b"], set()), "a")
        self.assertEqual(K.name_owner(["a", "b"], {"a"}), "b")                  # R-DNSN-12: the first holder left, the loser takes the name
        self.assertIsNone(K.name_owner(["a", "b"], {"a", "b"}))
        main = [{"mac": "m1", "hostname": "storm00001", "ip": "1.1.1.1"}, {"mac": "m2", "hostname": "storm00002", "ip": "1.1.1.2"}]
        dup = [{"mac": "d1", "hostname": "storm00001", "ip": "2.2.2.1"}]
        self.assertEqual(K.expected_names(main, dup, set(), "t"), {"storm00001.t": "1.1.1.1", "storm00002.t": "1.1.1.2"})
        self.assertEqual(K.expected_names(main, dup, {"m1", "m2"}, "t"), {"storm00001.t": "2.2.2.1", "storm00002.t": None})
        self.assertEqual(set(K.expected_names(main, dup, {"m1", "m2", "d1"}, "t").values()), {None})


class Wiring(unittest.TestCase):
    def test_phase_is_registered_everywhere(self):
        self.assertEqual({p: n for p, n, _ in genwf.PHASES}["K"], suite.PHASE_NODES["K"])
        self.assertIn("K", [p for p, _, _ in genwf.SA_PHASES])
        self.assertIs(suite.load_phase("K"), K)
        self.assertIn("K", suite.ALL_PHASE_NODES)

    def test_blocks_only_name_nodes_of_the_phase(self):
        for sa in (False, True):
            names = []
            for b in K.blocks(sa):
                names.append(b.name)
                for node in b.funcs:
                    self.assertIn(node, suite.PHASE_NODES["K"], (b.name, node))
            self.assertEqual(len(names), len(set(names)))
            self.assertIn("k2-storm", names)
            self.assertEqual(names[-1], "final")

    def test_config_has_a_big_enough_pool(self):
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20"}
        for shared in (False, True):
            for node in ("hosta", "hostb"):
                cfg = rigcfg.k_pair(node, macs, shared=shared)
                self.assertEqual(cfg["schema_version"], 2)
                self.assertTrue(cfg["lan"]["dns"]["register_leases"])
                self.assertEqual(cfg["lan"]["dhcp"]["lease_time"], rigcfg.K_LEASE_TIME)
                self.assertGreaterEqual(rigcfg.K_LEASE_TIME, 60)                 # R-VAL-208
                first, last = (int.from_bytes(socket.inet_aton(x.strip()), "big") for x in cfg["lan"]["dhcp"]["range"].split(" - "))
                self.assertGreaterEqual(last - first + 1, K.K_POOL_MIN)
                net = cfg["lan"]["address"]
                base, bits = net.split("/")
                mask = (0xFFFFFFFF << (32 - int(bits))) & 0xFFFFFFFF
                inside = lambda ip: int.from_bytes(socket.inet_aton(ip), "big") & mask == int.from_bytes(socket.inet_aton(base), "big") & mask  # noqa: E731
                self.assertTrue(inside(cfg["lan"]["dhcp"]["range"].split(" - ")[0]) and inside(cfg["lan"]["dhcp"]["range"].split(" - ")[1]))
                for r in cfg["lan"]["dhcp"]["reservations"]:
                    self.assertTrue(inside(r["ip"]))
                    ip = int.from_bytes(socket.inet_aton(r["ip"]), "big")
                    self.assertFalse(first <= ip <= last)
        self.assertGreaterEqual(rigcfg.K_PREFIX, 16)
        self.assertGreaterEqual(K.K_COUNT + K.K_DUP, 1)
        self.assertLessEqual(K.K_COUNT + K.K_DUP, K.K_POOL_MIN)

    def test_relay_subnets_are_in_the_config_and_match_the_storm(self):
        """Q-DHCP-2 decision A is built: K9 runs, and k_pair carries one relay subnet per storm relay (giaddr 10.200.N.1, a pool that holds the clients of the relay,
        the route back through cli1's reserved address)."""
        import dhcpstorm
        self.assertTrue(K.RELAY_SUPPORTED)
        self.assertEqual(K.K_RELAYS, rigcfg.K_RELAYS)
        self.assertLessEqual(rigcfg.K_RELAYS, dhcpstorm.MAX_RELAYS)
        macs = {"ens18": "02:aa:00:00:00:18", "ens19": "02:aa:00:00:00:19", "ens20": "02:aa:00:00:00:20"}
        for shared in (False, True):
            for node in ("hosta", "hostb"):
                cfg = rigcfg.k_pair(node, macs, shared=shared)
                subs = cfg["lan"]["dhcp"]["relay_subnets"]
                self.assertEqual(len(subs), rigcfg.K_RELAYS)
                for n, e in enumerate(subs, 1):
                    self.assertEqual(e["subnet"], dhcpstorm.relay_subnet(n))
                    lo, hi = (int(x.strip().split(".")[3]) for x in e["range"].split(" - "))
                    self.assertGreater(lo, 1)                                      # giaddr 10.200.N.1 (the default gateway) is outside the pool
                    self.assertGreaterEqual(hi - lo + 1, -(-K.K_COUNT // rigcfg.K_RELAYS))
                    self.assertEqual(e["via"], "192.168.17.50")
        for e in rigcfg.k_pair("hosta", macs)["lan"]["dhcp"]["reservations"]:
            if e["mac"] == rigcfg.RESERVED_MAC:
                self.assertEqual(e["ip"], rigcfg.K_RELAY_VIA)                     # the relays run on the host that holds this reservation

    def test_the_default_suite_file_does_not_select_k(self):
        self.assertNotIn("K", suite.selected_phases())


class Namespace(unittest.TestCase):
    def test_storm_and_transport_calls_are_inside_in_ns(self):
        """Run 319 (K7: OSError No such device): ens19 lives in netns lan, and a transport opens its sockets lazily, so every BroadcastTransport(), release_all()
        and Storm.run() call in suite_k.py must sit inside a `with L.in_ns(...)` block."""
        import ast
        src = open(K.__file__).read()
        tree = ast.parse(src)
        parents = {}
        for node in ast.walk(tree):
            for ch in ast.iter_child_nodes(node):
                parents[ch] = node

        def inside_ns(node):
            while node in parents:
                node = parents[node]
                if isinstance(node, ast.With) and any(isinstance(i.context_expr, ast.Call) and getattr(i.context_expr.func, "attr", "") == "in_ns" for i in node.items):
                    return True
            return False
        seen = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            f = node.func
            hit = f.attr in ("BroadcastTransport", "RelayEmuTransport", "release_all") or (f.attr == "run" and isinstance(f.value, ast.Name) and f.value.id == "st")
            if hit:
                seen += 1
                self.assertTrue(inside_ns(node), f"suite_k.py line {node.lineno}: {f.attr}() outside `with L.in_ns(...)`")
        self.assertGreaterEqual(seen, 4)

    def test_lag_unresolved_counts_only_acked_clients(self):
        clients = S.make_clients(20)
        tr = K.LagTracker("127.0.0.1", clients, every=10, step=0.01, domain="t")
        tr.pending = {c.idx: c for c in clients if c.idx % 10 == 0}
        tr.every = 10 ** 9
        clients[9].t_ack = time.monotonic()                      # idx 10 acked, idx 20 never
        tr.start()
        self.assertEqual(tr.finish(drain=0.3)[1], 1)
        self.assertEqual(tr.never_acked, 1)


class Tracker(unittest.TestCase):
    def test_lag_tracker_times_names_from_the_ack(self):
        """A fake resolver learns a name 0.5 s after the client was ACKed: the tracked lag is about that."""
        known = {}

        def answer(data):
            qend = 12
            while data[qend]:
                qend += 1 + data[qend]
            labels, i = [], 12
            while data[i]:
                labels.append(data[i + 1:i + 1 + data[i]].decode())
                i += 1 + data[i]
            qname = ".".join(labels)
            ip = known.get(qname)
            q = data[12:qend + 5]
            if ip is None:
                return data[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + q
            return data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        stop = threading.Event()

        def run():
            srv.settimeout(0.05)
            while not stop.is_set():
                try:
                    d, a = srv.recvfrom(512)
                except socket.timeout:
                    continue
                srv.sendto(answer(d), a)
        th = threading.Thread(target=run, daemon=True)
        th.start()
        self.addCleanup(lambda: (stop.set(), th.join(), srv.close()))
        clients = S.make_clients(40)
        now = time.monotonic()
        for c in clients:
            c.t_ack, c.state, c.ip = now, S.BOUND, f"10.0.0.{c.idx}"
        tr = K.LagTracker("127.0.0.1", clients, every=10, step=0.05, domain="t")
        orig = P.query_once
        P.query_once = lambda s, server, name, qtype="A", timeout=1.0, port=53: orig(s, server, name, qtype, timeout, srv.getsockname()[1])
        self.addCleanup(lambda: setattr(P, "query_once", orig))
        threading.Timer(0.5, lambda: known.update({f"{c.hostname}.t": c.ip for c in clients})).start()
        tr.start()
        lags, unresolved = tr.finish(drain=5)
        self.assertEqual(unresolved, 0)
        self.assertEqual(len(lags), 4)                                          # idx 10, 20, 30, 40
        self.assertTrue(all(0.45 <= x <= 1.5 for x in lags), lags)


if __name__ == "__main__":
    unittest.main()
