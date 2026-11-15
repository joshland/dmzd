# SPDX-License-Identifier: GPL-2.0-only
"""tests/rig/dhcpstorm.py and dnsprobe.py: the pure parts and the event loop against an in-memory DHCP server and a loopback DNS server."""
import os
import socket
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig"))
import dhcpc  # noqa: E402
import dhcpstorm as S  # noqa: E402
import dnsprobe as P  # noqa: E402


def reply(req, msgtype, yiaddr, server="192.168.17.1"):
    """A BOOTREPLY for the parsed request `req` (dhcpc.parse output)."""
    opts = bytes([53, 1, msgtype, 54, 4]) + socket.inet_aton(server) + bytes([51, 4]) + struct.pack("!I", 600) + b"\xff"
    hw = bytes(int(x, 16) for x in req["chaddr"].split(":"))
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, req["xid"], 0, req["flags"], b"\0" * 4, socket.inet_aton(yiaddr), b"\0" * 4,
                      socket.inet_aton(req["giaddr"]), hw.ljust(16, b"\0"), b"", b"")
    return pkt + dhcpc.MAGIC + opts


class FakeKea:
    """A transport that is its own server: a pool, a drop rule, an optional NAK once per MAC."""

    def __init__(self, pool=10000, drop_first_discover=False, nak_once=False, require_giaddr=False):
        self.pool, self.next = pool, 0
        self.leases, self.out, self.sent, self.released = {}, [], [], []
        self.dropped, self.nak_once, self.naked = set(), nak_once, set()
        self.drop_first, self.require_giaddr = drop_first_discover, require_giaddr

    def _ip(self, mac):
        if mac not in self.leases:
            if self.next >= self.pool:
                return None
            self.leases[mac] = f"10.{self.next >> 16 & 255}.{self.next >> 8 & 255}.{self.next & 255}"
            self.next += 1
        return self.leases[mac]

    def send(self, c, pkt):
        p = dhcpc.parse(pkt)
        self.sent.append(p)
        if self.require_giaddr and p["giaddr"] == "0.0.0.0":
            return
        if p["type"] == S.DISCOVER:
            if self.drop_first and p["chaddr"] not in self.dropped:
                self.dropped.add(p["chaddr"])
                return
            ip = self._ip(p["chaddr"])
            if ip:
                self.out.append(reply(p, S.OFFER, ip))
        elif p["type"] == S.REQUEST:
            if self.nak_once and p["chaddr"] not in self.naked:
                self.naked.add(p["chaddr"])
                self.out.append(reply(p, S.NAK, "0.0.0.0"))
            else:
                self.out.append(reply(p, S.ACK, self.leases[p["chaddr"]]))

    def release(self, c, pkt):
        self.released.append(dhcpc.parse(pkt))

    def recv(self, wait):
        out, self.out = self.out, []
        return out

    def close(self):
        pass


class Deaf(FakeKea):
    def send(self, c, pkt):
        pass


class Names(unittest.TestCase):
    def test_serialized_names(self):
        self.assertEqual(S.mac_for(1), "02:00:5a:00:00:01")
        self.assertEqual(S.mac_for(0x0102ff), "02:00:5a:01:02:ff")
        self.assertEqual(S.hostname_for(1), "storm00001")
        self.assertEqual(S.hostname_for(12345, "x", 6), "x012345")
        self.assertEqual(S.relay_name(7), "r007")
        self.assertEqual(S.relay_giaddr(7), "10.200.7.1")
        self.assertEqual(S.relay_subnet(250), "10.200.250.0/24")
        for bad in (0, S.MAX_RELAYS + 1):
            with self.assertRaises(ValueError):
                S.relay_giaddr(bad)
        with self.assertRaises(ValueError):
            S.mac_for(1 << 24)

    def test_unique_macs_and_names(self):
        cs = S.make_clients(5000)
        self.assertEqual(len({c.mac for c in cs}), 5000)
        self.assertEqual(len({c.hostname for c in cs}), 5000)

    def test_relay_spread(self):
        cs = S.make_clients(30, relays=3, iface_fmt="rc{n:03d}")
        self.assertEqual({c.relay for c in cs}, {1, 2, 3})
        self.assertEqual(cs[0].iface, f"rc{cs[0].relay:03d}")
        self.assertIsNone(S.relay_of(5, 0))


class Packets(unittest.TestCase):
    def test_relayed_packet_has_giaddr_hops_and_option82(self):
        pkt = S.build(S.DISCOVER, 7, "02:00:5a:00:00:01", "storm00001", giaddr="10.200.3.1", circuit="r003", broadcast=False)
        p = dhcpc.parse(pkt)
        self.assertEqual(p["giaddr"], "10.200.3.1")
        self.assertEqual(pkt[3], 1)                     # hops
        self.assertEqual(p["flags"], 0)
        self.assertEqual(p["options"][82], b"\x01\x04r003\x02\x04r003")
        self.assertEqual(p["options"][12], b"storm00001")

    def test_local_packet_has_none(self):
        p = dhcpc.parse(S.build(S.DISCOVER, 7, "02:00:5a:00:00:01"))
        self.assertEqual(p["giaddr"], "0.0.0.0")
        self.assertNotIn(82, p["options"])
        self.assertEqual(p["flags"], 0x8000)

    def test_frame_filter(self):
        udp = struct.pack("!HHHH", 67, 68, 8 + 3, 0) + b"abc"
        ip = bytes([0x45, 0, 0, 31, 0, 0, 0, 0, 64, 17, 0, 0]) + b"\0" * 8
        frame = b"\xff" * 12 + b"\x08\x00" + ip + udp
        self.assertEqual(S.udp_payload_from_frame(frame, 68), b"abc")
        self.assertIsNone(S.udp_payload_from_frame(frame, 67))
        self.assertIsNone(S.udp_payload_from_frame(b"short", 68))

    def test_default_iface(self):
        head = "Iface\tDestination\tGateway\tFlags\n"
        self.assertEqual(S.default_iface(head + "ens18\t00000000\t0105010A\t0003\nens19\t0011A8C0\t00000000\t0001\n"), "ens18")
        self.assertIsNone(S.default_iface(head + "ens19\t0011A8C0\t00000000\t0001\n"))

    def test_percentile(self):
        v = list(range(1, 101))
        self.assertEqual(S.percentile(v, 0.5), 50)
        self.assertEqual(S.percentile(v, 0.99), 99)
        self.assertEqual(S.percentile(v, 1.0), 100)
        self.assertIsNone(S.percentile([], 0.5))

    def test_client_frame_has_source_zero_and_a_valid_header(self):
        """K9: a relayed client's DISCOVER leaves from 0.0.0.0 (a kernel socket would use a local address, which dhcp-helper on the same host never relays)."""
        import struct
        f = S.client_frame("02:00:5c:00:00:01", b"X" * 10)
        self.assertEqual(f[:6], b"\xff" * 6)
        self.assertEqual(f[6:12], bytes.fromhex("02005c000001"))
        ip = f[14:34]
        self.assertEqual(ip[12:16], b"\0\0\0\0")
        self.assertEqual(ip[16:20], b"\xff" * 4)
        self.assertEqual(S.ip_checksum(ip), 0)           # a header with a correct checksum sums to zero
        self.assertEqual(struct.unpack("!HHH", f[34:40]), (68, 67, 18))
        self.assertEqual(f[42:], b"X" * 10)

    def test_relay_net_commands(self):
        cmds, argv = S.relay_net_up_commands(3, "192.168.17.1")
        self.assertEqual(argv, ["dhcp-helper", "-n", "-s", "192.168.17.1", "-i", "rl001", "-i", "rl002", "-i", "rl003"])
        self.assertIn("ip addr add 10.200.2.1/24 dev rl002", cmds)
        self.assertIn("ip link add rl003 type veth peer name rc003", cmds)
        # K9: the client's DISCOVER has a local source address in the shared namespace; the relay side must accept it (accept_local) or the kernel drops it
        self.assertIn("sysctl -qw net.ipv4.conf.rl002.accept_local=1 net.ipv4.conf.rl002.rp_filter=0", cmds)
        self.assertTrue(any("conf.default.accept_local=1" in c for c in cmds))
        with self.assertRaises(ValueError):
            S.relay_net_up_commands(0, "x")
        self.assertEqual(len(S.relay_net_down_commands(3)), 5)


class Loop(unittest.TestCase):
    def run_storm(self, kea, n=300, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("timeout", 0.05)
        return S.run_storm(kea, n, **kw)

    def test_full_dora_for_every_client(self):
        kea = FakeKea()
        res, st = self.run_storm(kea, 500, concurrency=100)
        self.assertEqual((res["acked"], res["failed"], res["offers_lost"], res["naks"], res["duplicate_addresses"]), (500, 0, 0, 0, 0))
        self.assertGreater(res["leases_per_sec"], 0)
        self.assertEqual(res["dora_latency"]["n"], 500)
        rows = S.lease_table(st.clients)
        self.assertEqual(len(rows), 500)
        self.assertEqual(rows[0]["hostname"], "storm00001")
        self.assertEqual({p["options"][12] for p in kea.sent}, {c.hostname.encode() for c in st.clients})

    def test_lost_offers_are_retried_and_counted(self):
        res, _ = self.run_storm(FakeKea(drop_first_discover=True), 50)
        self.assertEqual((res["acked"], res["offers_lost"], res["failed"]), (50, 50, 0))

    def test_nak_restarts_the_dora(self):
        res, st = self.run_storm(FakeKea(nak_once=True), 40)
        self.assertEqual((res["acked"], res["naks"], res["failed"]), (40, 40, 0))
        self.assertTrue(all(c.attempts == 2 for c in st.clients))

    def test_exhausted_pool_fails_the_rest_with_a_reason(self):
        res, _ = self.run_storm(FakeKea(pool=30), 50, retries=1)
        self.assertEqual((res["acked"], res["failed"], res["fail_reasons"]), (30, 20, {"no offer": 20}))

    def test_relayed_storm_sends_giaddr_and_option82(self):
        kea = FakeKea(require_giaddr=True)
        res, st = self.run_storm(kea, 60, relays=6, relayed=True)
        self.assertEqual((res["acked"], res["relays"]), (60, 6))
        self.assertTrue(all(p["giaddr"].startswith("10.200.") and 82 in p["options"] for p in kea.sent))
        self.assertTrue(all(p["flags"] == 0 for p in kea.sent))

    def test_release_goes_to_the_server_with_ciaddr(self):
        kea = FakeKea()
        res, st = self.run_storm(kea, 20, release=True)
        self.assertEqual(res["released"], 20)
        self.assertEqual({p["ciaddr"] for p in kea.released}, {c.ip for c in st.clients})
        self.assertEqual({p["type"] for p in kea.released}, {S.RELEASE})

    def test_release_a_subset_only(self):
        kea = FakeKea()
        res, st = self.run_storm(kea, 20)
        self.assertEqual(st.release_all(lambda c: c.idx % 2 == 0), 10)
        self.assertEqual(sum(1 for c in st.clients if c.state == S.RELEASED), 10)
        self.assertEqual(st.release_all(), 10)          # the rest

    def test_release_is_paced(self):
        """K7 (run 354): 1188 DHCPRELEASE sent in one burst overran Kea's receive buffer and 77 were processed; with a rate every release is followed by a sleep of 1/rate."""
        kea = FakeKea()
        res, st = self.run_storm(kea, 20)
        naps = []
        self.assertEqual(st.release_all(rate=200, sleep=naps.append), 20)
        self.assertEqual(naps, [1 / 200] * 20)
        res, st = self.run_storm(FakeKea(), 20)
        naps = []
        self.assertEqual(st.release_all(sleep=naps.append), 20)
        self.assertEqual(naps, [])                      # no rate, no pacing (the old behaviour)

    def test_time_limit_fails_the_unfinished(self):
        res, _ = self.run_storm(Deaf(), 10, max_seconds=0.2, timeout=5)
        self.assertEqual((res["acked"], res["failed"]), (0, 10))

    def test_rate_paces_the_starts(self):
        t0 = time.monotonic()
        res, _ = self.run_storm(FakeKea(), 40, rate=200)
        self.assertGreaterEqual(time.monotonic() - t0, 0.15)    # 40 clients at 200 a second: about 0.2 s
        self.assertEqual(res["acked"], 40)


class Dns(unittest.TestCase):
    def test_query_encoding(self):
        q = P.build_query(0x1234, "storm00001.iso1.test")
        self.assertEqual(q[:4], b"\x12\x34\x01\x00")
        self.assertTrue(q.endswith(b"\x00\x00\x01\x00\x01"))
        with self.assertRaises(ValueError):
            P.build_query(1, "a" * 64 + ".test")

    def fake_server(self, handler):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        stop = threading.Event()

        def run():
            s.settimeout(0.1)
            while not stop.is_set():
                try:
                    data, a = s.recvfrom(512)
                except socket.timeout:
                    continue
                r = handler(data)
                if r:
                    s.sendto(r, a)
        th = threading.Thread(target=run, daemon=True)
        th.start()
        self.addCleanup(lambda: (stop.set(), th.join(), s.close()))
        return s.getsockname()[1]

    @staticmethod
    def answer(data, ip="10.9.8.7", rcode=0):
        qend = 12
        while data[qend]:
            qend += 1 + data[qend]
        qend += 5
        hdr = data[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, 0 if rcode else 1, 0, 0)
        ans = b"" if rcode else b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        return hdr + data[12:qend] + ans

    def test_parse_answer(self):
        q = P.build_query(5, "x.test")
        r = P.parse_response(self.answer(q))
        self.assertEqual((r["id"], r["rcode"], r["answers"]), (5, "NOERROR", [("A", "10.9.8.7")]))
        self.assertEqual(P.parse_response(self.answer(q, rcode=3))["rcode"], "NXDOMAIN")

    def test_resolve_all_finds_the_wrong_ones(self):
        port = self.fake_server(lambda d: self.answer(d))
        expect = {f"storm{i:05d}.t": ("10.9.8.7" if i % 10 else "10.1.1.1") for i in range(40)}
        out, wrong = P.resolve_all("127.0.0.1", expect, workers=4, timeout=0.5, port=port)
        self.assertEqual(len(out), 40)
        self.assertEqual(len(wrong), 4)
        self.assertEqual(wrong[0][1], "NOERROR")

    def test_settle_names_waits_for_a_change_and_gone(self):
        state = {"gone": False}

        def h(d):
            return self.answer(d, rcode=0 if not state["gone"] else 3)
        port = self.fake_server(h)
        threading.Timer(0.6, lambda: state.update(gone=True)).start()
        expect = {f"storm{i:05d}.t": None for i in range(8)}
        wrong, secs, done = P.settle_names("127.0.0.1", expect, 5, workers=2, port=port, step=0.1)
        self.assertEqual(wrong, [])
        self.assertGreaterEqual(secs, 0.5)
        self.assertEqual(len(done), 8)
        wrong, secs, _ = P.settle_names("127.0.0.1", {"x.t": "10.9.8.7"}, 0.6, workers=1, port=port, step=0.1)      # now NXDOMAIN: never matches
        self.assertEqual(wrong[0][:2], ("x.t", "NXDOMAIN"))

    def test_probe_collects_latency_and_timeouts(self):
        calls = []

        def h(d):
            calls.append(1)
            return None if len(calls) % 5 == 0 else self.answer(d)
        port = self.fake_server(h)
        p = P.Probe("127.0.0.1", {"lease": ["a.t", "b.t"], "up": ["c.t"]}, rate=300, workers=2, timeout=0.1, port=port).start()
        time.sleep(0.6)
        samples = p.stop()
        s = P.summarize(samples)
        self.assertGreater(s["n"], 20)
        self.assertGreaterEqual(s["timeouts"], 1)
        self.assertEqual({x.tag for x in samples}, {"lease", "up"})
        self.assertIsNotNone(s["lat_ms"]["p99"])
        self.assertEqual(P.summarize(samples, "up")["n"], sum(1 for x in samples if x.tag == "up"))


if __name__ == "__main__":
    unittest.main()
