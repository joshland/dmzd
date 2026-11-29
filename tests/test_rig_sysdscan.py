"""The startup and shutdown scan of a rig node (tests/rig/sysdscan.py): pure parsing of systemd's structured journal records and the checks on them."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "rig"))
import sysdscan as S  # noqa: E402


def rec(t, mid, unit=None, msg=""):
    e = {"__MONOTONIC_TIMESTAMP": str(int(t * 1e6)), "MESSAGE_ID": mid, "MESSAGE": msg}
    if unit:
        e["UNIT"] = unit
    return json.dumps(e)


BOOT = "\n".join([
    rec(4.0, S.STARTING, "systemd-networkd.service"), rec(4.2, S.STARTED, "systemd-networkd.service"),
    rec(4.3, S.STARTING, "dmz-ha-guard.service"), rec(5.0, S.STARTED, "dmz-ha-guard.service"),
    rec(5.1, S.STARTING, "keepalived.service"), rec(5.3, S.STARTED, "keepalived.service"),
    rec(9.5, S.STARTED, "network-online.target", "Reached target Network is Online."),
    rec(10.0, S.STARTING, "kea-dhcp4.service"), rec(12.0, S.FAILED, "kea-dhcp4.service"),
    rec(12.5, None, "chronyd.service", "chronyd.service: start operation timed out. Terminating."),
    rec(20.0, S.FINISHED, None, "Startup finished in 1.2s (firmware) + 3.000s (kernel) + 17.000s (userspace) = 21.200s."),
    rec(5000.0, S.STARTING, "late.service"), rec(5001.0, S.STARTED, "late.service"),
    "not json",
])

SHUT = "\n".join([
    rec(10.0, S.STARTING, "keepalived.service"), rec(10.2, S.STARTED, "keepalived.service"),
    rec(500.0, S.STOPPED, "multi-user.target", "Stopped target Multi-User System."),
    rec(500.1, S.STOPPING, "keepalived.service"),
    rec(500.2, S.STOPPING, "systemd-networkd.service"), rec(500.3, S.STOPPED, "systemd-networkd.service"),
    rec(501.5, S.STOPPED, "keepalived.service"),
    rec(500.4, S.STOPPING, "conntrackd.service"),
    rec(590.4, None, "conntrackd.service", "conntrackd.service: State 'stop-sigterm' timed out. Killing."),
    rec(590.5, S.STOPPED, "conntrackd.service"),
    rec(500.5, S.STOPPING, "docker.service"), rec(590.0, None, "docker.service", "docker.service: State 'stop-sigterm' timed out. Killing."),
    rec(591.0, S.STOPPED, "docker.service"),
    rec(592.0, None, None, "Journal stopped"),
])


class Parse(unittest.TestCase):
    def test_durations(self):
        self.assertAlmostEqual(S.secs("1min 2.5s"), 62.5)
        self.assertAlmostEqual(S.secs("850ms"), 0.85)
        self.assertAlmostEqual(S.secs("21.183s"), 21.183)

    def test_startup(self):
        up = S.startup(S.entries(BOOT))
        self.assertEqual((up["kernel"], up["userspace"], up["total"]), (3.0, 17.0, 21.2))
        self.assertAlmostEqual(up["online"], 6.5)                   # 9.5 since boot, 3.0 s of it the kernel
        self.assertAlmostEqual(up["online_net"], 5.5)               # networkd began to start at 4.0
        self.assertAlmostEqual(up["pre_networkd"], 1.0)
        self.assertEqual(up["units"]["dmz-ha-guard.service"][2], "done")
        self.assertAlmostEqual(up["units"]["dmz-ha-guard.service"][1] - up["units"]["dmz-ha-guard.service"][0], 0.7)
        self.assertEqual(up["units"]["kea-dhcp4.service"][2], "failed")
        self.assertNotIn("late.service", up["units"])               # hours after the boot: not the startup
        self.assertEqual(up["failed"], ["kea-dhcp4.service"])
        self.assertEqual(len(up["timeouts"]), 1)

    def test_shutdown(self):
        down = S.shutdown(S.entries(SHUT))
        self.assertEqual(down["t0"], 500.0)                          # the stop of multi-user.target
        self.assertAlmostEqual(down["total"], 92.0)
        self.assertNotIn("keepalived.service", [u for u, v in down["units"].items() if v[0] < 500])
        self.assertAlmostEqual(down["units"]["keepalived.service"][1] - down["units"]["keepalived.service"][0], 1.4)
        self.assertEqual(len(down["timeouts"]), 2)
        self.assertEqual(S.order_violations(down["units"]), [("keepalived.service", "systemd-networkd.service"), ("conntrackd.service", "systemd-networkd.service")])

    def test_vrrp_last_words(self):
        self.assertEqual(S.master_at_shutdown("(VI_1) Entering BACKUP STATE\n(VI_1) Entering MASTER STATE\n(VI_1) sent 0 priority\n"), (True, True))
        self.assertEqual(S.master_at_shutdown("(VI_1) Entering MASTER STATE\nStopping\n"), (True, False))
        self.assertEqual(S.master_at_shutdown("(VI_1) sent 0 priority\n(VI_1) Entering BACKUP STATE\n"), (False, False))

    def test_a_journal_without_the_stop_is_not_judged(self):
        """Run 948: the rebooted node's journal of the previous boot ends while keepalived is still MASTER, with no stop line; that is not a failure.
        A stop that was logged without priority 0 still fails."""
        self.assertFalse(S.stop_logged("(VI_1) Entering MASTER STATE\n"))
        self.assertTrue(S.stop_logged("(VI_1) Entering MASTER STATE\nStopping LVS and VRRP High Availability Monitor...\n"))
        up = {"failed": [], "timeouts": [], "online": 5.0}
        down = {"failed": [], "timeouts": [], "units": {}}
        lost = dict((i, ok) for i, ok, _ in S.findings(up, down, "(VI_1) Entering MASTER STATE\n", []))
        self.assertTrue(lost["vrrp.priority0"])
        logged = dict((i, ok) for i, ok, _ in S.findings(up, down, "(VI_1) Entering MASTER STATE\nStopping\n", []))
        self.assertFalse(logged["vrrp.priority0"])


class Findings(unittest.TestCase):
    def found(self, ka="", corrupt=()):
        return {fid: (ok, text) for fid, ok, text in S.findings(S.startup(S.entries(BOOT)), S.shutdown(S.entries(SHUT)), ka, list(corrupt))}

    def test_every_check_fails_where_it_must(self):
        f = self.found(ka="(VI_1) Entering MASTER STATE\nStopping LVS and VRRP High Availability Monitor...\n", corrupt=["File /var/log/journal/x.journal corrupted or uncleanly shut down, renaming and replacing."])
        for fid in ("start.failed", "start.timeout", "stop.timeout", "stop.order", "vrrp.priority0", "corrupt"):
            self.assertFalse(f[fid][0], fid)
        self.assertTrue(f["online"][0])
        self.assertTrue(f["stop.failed"][0])
        self.assertIn("conntrackd.service", f["stop.timeout"][1])
        self.assertIn("docker.service", f["stop.timeout"][1])          # named, but another unit's timeout does not fail the stack's check
        self.assertIn("kea-dhcp4.service", f["start.failed"][1])

    def test_a_clean_boot_passes(self):
        up = S.startup(S.entries("\n".join([rec(4.0, S.STARTING, "keepalived.service"), rec(4.5, S.STARTED, "keepalived.service"),
                                             rec(8.0, S.STARTED, "network-online.target"),
                                             rec(10.0, S.FINISHED, None, "Startup finished in 3.0s (kernel) + 7.0s (userspace) = 10.0s.")])))
        down = S.shutdown(S.entries("\n".join([rec(100.0, S.STOPPED, "multi-user.target"), rec(100.1, S.STOPPING, "keepalived.service"),
                                               rec(100.4, S.STOPPED, "keepalived.service"), rec(100.5, S.STOPPING, "systemd-networkd.service"),
                                               rec(100.6, S.STOPPED, "systemd-networkd.service")])))
        f = S.findings(up, down, "(VI_1) Entering MASTER STATE\n(VI_1) sent 0 priority\n", [])
        self.assertTrue(all(ok for _, ok, _ in f), f)
        self.assertEqual({fid for fid, _, _ in f}, {"start.failed", "start.timeout", "online", "corrupt", "stop.timeout", "stop.failed", "stop.order", "vrrp.priority0"})

    def test_no_previous_boot_checks_only_the_startup(self):
        f = S.findings(S.startup(S.entries(BOOT)), None, "", [])
        self.assertEqual({fid for fid, _, _ in f}, {"start.failed", "start.timeout", "online", "corrupt"})

    def test_the_online_limit(self):
        up = S.startup(S.entries("\n".join([rec(20.0, S.STARTED, "network-online.target"),
                                             rec(30.0, S.FINISHED, None, "Startup finished in 3.0s (kernel) + 27.0s (userspace) = 30.0s.")])))
        ok, text = {fid: (ok, t) for fid, ok, t in S.findings(up, None, "", [])}["online"]
        self.assertFalse(ok, text)                                      # 17 s after userspace began, limit 15 (no networkd record: the old basis)

    def test_online_is_judged_from_networkd_start(self):
        """Run 967: 32 s after userspace began, but online within a second of networkd's start; the time before networkd is tracked, not judged."""
        up = S.startup(S.entries("\n".join([rec(5.0, S.STARTING, "boot.mount"), rec(16.0, S.STARTED, "boot.mount"),
                                             rec(33.0, S.STARTING, "systemd-networkd.service"), rec(33.2, S.STARTED, "systemd-networkd.service"),
                                             rec(34.0, S.STARTED, "network-online.target"),
                                             rec(40.0, S.FINISHED, None, "Startup finished in 3.0s (kernel) + 37.0s (userspace) = 40.0s.")])))
        ok, text = {fid: (ok, t) for fid, ok, t in S.findings(up, None, "", [])}["online"]
        self.assertTrue(ok, text)
        self.assertIn("1.0 s after systemd-networkd began to start", text)
        self.assertIn("30.0 s of it before networkd", text)
        self.assertEqual(up["pre_slow"][0][1], "boot.mount")
        late = S.startup(S.entries("\n".join([rec(4.0, S.STARTING, "systemd-networkd.service"), rec(4.2, S.STARTED, "systemd-networkd.service"),
                                               rec(25.0, S.STARTED, "network-online.target"),
                                               rec(30.0, S.FINISHED, None, "Startup finished in 3.0s (kernel) + 27.0s (userspace) = 30.0s.")])))
        self.assertFalse({fid: ok for fid, ok, _ in S.findings(late, None, "", [])}["online"])   # 21 s after networkd: still a failure


class Lines(unittest.TestCase):
    def test_key_value_lines_for_loki(self):
        up, down = S.startup(S.entries(BOOT)), S.shutdown(S.entries(SHUT))
        out = S.lines("Z", "hostb", up, down, S.findings(up, down, "", []), run="900", sha="abcdef12", boot="b-1")
        self.assertTrue(all(ln.startswith("phase=Z node=hostb run=900 sha=abcdef12 boot_id=b-1 kind=") for ln in out))
        self.assertTrue(any("kind=start unit=dmz-ha-guard.service at=4.30 seconds=0.70 result=done" in ln for ln in out))
        self.assertTrue(any("kind=stop unit=keepalived.service at=0.10 seconds=1.40 result=done" in ln for ln in out))
        self.assertTrue(any("kind=finding id=stop.order result=fail" in ln for ln in out))
        self.assertTrue(out[-1].endswith("kind=summary kernel=3.00 userspace=17.00 total=21.20 online=6.50 shutdown=92.00 online_net=5.50 pre_networkd=1.00"))
        self.assertFalse(any(" " in v for ln in out for v in [p.split("=", 1)[1] for p in ln.split(" ") if "=" in p]))


class DmzdAgrees(unittest.TestCase):
    """Q-ALERT-2: phase Z checks dmzd's own boot verdict (dmzctl doctor's boot lines) against the scan."""

    def doc(self, *alerts, starting=False):
        if starting:
            return json.dumps({"findings": [{"check": "boot", "level": "ok", "text": "the boot is still starting: ..."}]})
        fs = [{"check": "config", "level": "ok", "text": "valid"}, {"check": "boot", "level": "ok", "text": "kernel 2.0 s"}]
        return json.dumps({"findings": fs + [{"check": "boot", "level": "warn", "alert": a, "text": "x"} for a in alerts]})

    def test_verdict(self):
        self.assertEqual(S.dmzd_verdict(self.doc("AL-BOOT-1", "AL-BOOT-6")), {"AL-BOOT-1", "AL-BOOT-6"})
        self.assertEqual(S.dmzd_verdict(self.doc()), set())
        self.assertIsNone(S.dmzd_verdict(self.doc(starting=True)))
        self.assertIsNone(S.dmzd_verdict(json.dumps({"findings": [{"check": "config", "level": "ok"}]})))
        self.assertIsNone(S.dmzd_verdict("dmzctl: unknown flag"))

    def test_unjudged_why(self):
        self.assertIn("not JSON", S.unjudged_why("dmzctl: unknown flag"))
        self.assertIn("still starting", S.unjudged_why(self.doc(starting=True)))
        why = S.unjudged_why(json.dumps({"findings": [{"check": "config", "level": "defect", "text": "bad yaml"}]}))
        self.assertIn("config: bad yaml", why)

    def test_wait_finished(self):
        seq = iter(["starting", "starting", "degraded"])
        slept = []
        self.assertEqual(S.wait_finished(state=lambda: next(seq), sleep=slept.append), "degraded")
        self.assertEqual(len(slept), 2)
        self.assertEqual(S.wait_finished(limit=10, state=lambda: "starting", sleep=lambda s: None), "starting")

    def test_agreement(self):
        slow = [("online", False, "x"), ("start.failed", True, "x")]
        quick = [("online", True, "x"), ("start.failed", True, "x")]
        cases = [(slow, {"AL-BOOT-1"}, True), (slow, set(), False), (quick, {"AL-BOOT-1"}, False), (quick, {"AL-BOOT-6"}, True),
                 ([("start.failed", False, "x")], set(), False), ([("start.failed", False, "x")], {"AL-BOOT-4"}, True),
                 (quick, {"AL-BOOT-4"}, True),  # one way: dmzd may raise AL-BOOT-4 for a timeout the scan counts elsewhere
                 (slow, None, True)]
        for found, ids, want in cases:
            self.assertEqual(S.agreement(found, ids)[0], want, (found, ids))


if __name__ == "__main__":
    unittest.main()
