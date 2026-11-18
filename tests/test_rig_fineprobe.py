# SPDX-License-Identifier: GPL-2.0-only
"""FineProbe (tests/rig/suitelib.py): a 20 ms UDP echo probe whose only product is the gaps between replies, so a planned failover can be measured below a second
(the HTTP probe of phase W has a 1 s timeout: its '1.0 s' means 'at most about a second')."""
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import suitelib as L  # noqa: E402


class Gaps(unittest.TestCase):
    def test_gaps_are_the_time_between_replies_above_the_threshold(self):
        got = L.fine_gaps([0.00, 0.02, 0.04, 0.30, 0.32, 0.34, 1.34, 1.36], threshold=0.1)
        self.assertEqual([(round(a, 2), round(g, 2)) for a, g in got], [(0.04, 0.26), (0.34, 1.0)])

    def test_no_gap_no_entry_and_few_samples_are_safe(self):
        self.assertEqual(L.fine_gaps([0.0, 0.02, 0.04], threshold=0.1), [])
        self.assertEqual(L.fine_gaps([0.5], threshold=0.1), [])
        self.assertEqual(L.fine_gaps([], threshold=0.1), [])

    def test_the_summary_names_the_longest_gap_and_the_reply_rate(self):
        s = L.fine_summary([0.0, 0.02, 0.04, 0.3, 0.32], sent=40, interval=0.02)
        self.assertIn("longest gap 0.26 s", s)
        self.assertIn("5 of 40", s)


class Live(unittest.TestCase):
    def test_against_a_local_echo_server_there_is_no_gap(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        stop = threading.Event()

        def echo():
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    d, a = srv.recvfrom(2048)
                    srv.sendto(d, a)
                except OSError:
                    pass
        th = threading.Thread(target=echo, daemon=True)
        th.start()
        p = L.FineProbe("127.0.0.1", port, interval=0.02)
        p.start()
        import time
        time.sleep(1.0)
        p.stop()
        p.join(timeout=3)
        stop.set()
        srv.close()
        self.assertGreater(len(p.replies), 25)
        self.assertEqual(L.fine_gaps(p.replies, threshold=0.2), [])


if __name__ == "__main__":
    unittest.main()
