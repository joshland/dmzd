"""The fake ISP gateway of phase W (tests/rig/ispfix.py): DHCP decisions, frame classification, the nft counters, and the whole fixture in a
namespace lab (tests/rig/lab_ispfix.py: two nodes, the same MAC from two places, a foreign MAC, INIT-REBOOT, both lock modes)."""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
RIG = os.path.join(ROOT, "tests", "rig")
sys.path.insert(0, RIG)

import dhcpc  # noqa: E402
import ispfix as F  # noqa: E402

SHARED, OTHER = "02:dd:7a:00:11:99", "02:77:5a:00:00:66"


def req(msg, mac=SHARED, requested=None, server=None, ciaddr="0.0.0.0", broadcast=True):
    return dhcpc.parse(dhcpc.build(msg, 4242, mac, hostname="rig", requested=requested, server=server, ciaddr=ciaddr, broadcast=broadcast))


def reply_type(raw):
    return dhcpc.parse(raw.replace(b"\x02\x01\x06", b"\x01\x01\x06", 1))["type"] if raw else None


class Dhcp(unittest.TestCase):
    def pol(self, **kw):
        return F.Policy(**dict(dict(mode="fixed", mac=SHARED, dns=["172.16.77.11", "172.16.77.21"]), **kw))

    def test_discover_gets_the_one_address(self):
        rep, dest, ent = self.pol().handle(req(dhcpc.DISCOVER))
        p = dhcpc.parse(rep.replace(b"\x02\x01\x06", b"\x01\x01\x06", 1))
        self.assertEqual((p["type"], p["yiaddr"], dest, ent["reply"]), (dhcpc.OFFER, F.LEASE_IP, ("255.255.255.255", 68), "OFFER"))
        lease = dhcpc.Lease(p, SHARED)
        self.assertEqual((lease.router, lease.dns, lease.lease_time, lease.t1, lease.prefix, lease.server),
                         ([F.GW], ["172.16.77.11", "172.16.77.21"], 600, 300, 24, F.GW))

    def test_request_variants(self):
        pol = self.pol()
        cases = [("selecting", req(dhcpc.REQUEST, requested=F.LEASE_IP, server=F.GW), "ACK"),
                 ("init-reboot", req(dhcpc.REQUEST, requested=F.LEASE_IP), "ACK"),
                 ("renew", req(dhcpc.REQUEST, ciaddr=F.LEASE_IP, broadcast=False), "ACK"),
                 ("selecting", req(dhcpc.REQUEST, requested="100.64.77.99", server=F.GW), "NAK"),
                 ("init-reboot", req(dhcpc.REQUEST, requested="100.64.77.99"), "NAK"),
                 ("renew", req(dhcpc.REQUEST, ciaddr="100.64.77.99", broadcast=False), "NAK")]
        for variant, r, want in cases:
            rep, dest, ent = pol.handle(r)
            self.assertEqual((ent["variant"], ent["reply"]), (variant, want), ent)
            self.assertEqual(reply_type(rep), {"ACK": dhcpc.ACK, "NAK": dhcpc.NAK}[want])

    def test_replies_go_where_the_client_can_hear_them(self):
        pol = self.pol()
        self.assertEqual(pol.handle(req(dhcpc.REQUEST, ciaddr=F.LEASE_IP, broadcast=False))[1], (F.LEASE_IP, 68))      # a renewal is unicast
        self.assertEqual(pol.handle(req(dhcpc.REQUEST, ciaddr=F.LEASE_IP, broadcast=True))[1], ("255.255.255.255", 68))
        self.assertEqual(pol.handle(req(dhcpc.REQUEST, requested="100.64.77.99"))[1], ("255.255.255.255", 68))        # a NAK is broadcast

    def test_a_request_for_another_server_is_ignored(self):
        rep, dest, ent = self.pol().handle(req(dhcpc.REQUEST, requested=F.LEASE_IP, server="100.64.77.2"))
        self.assertIsNone(rep)
        self.assertIn("addressed to server", ent["why"])

    def test_other_macs_and_other_messages_get_no_answer(self):
        pol = self.pol()
        for r in (req(dhcpc.DISCOVER, mac=OTHER), req(dhcpc.REQUEST, mac=OTHER, requested=F.LEASE_IP)):
            rep, dest, ent = pol.handle(r)
            self.assertIsNone(rep)
            self.assertIn("not the allowed MAC", ent["why"])
        for r in (req(dhcpc.RELEASE), req(dhcpc.DECLINE)):
            self.assertIsNone(pol.handle(r)[0])
        self.assertEqual(pol.mac, SHARED)

    def test_first_mode_locks_to_the_first_mac_and_stays(self):
        locked = []
        pol = self.pol(mode="first", mac=None, on_lock=locked.append)
        self.assertIsNone(pol.mac)
        self.assertIsNotNone(pol.handle(req(dhcpc.DISCOVER, mac=OTHER))[0])
        self.assertEqual((pol.mac, locked), (OTHER, [OTHER]))
        rep, dest, ent = pol.handle(req(dhcpc.DISCOVER, mac=SHARED))
        self.assertIsNone(rep)
        self.assertEqual(locked, [OTHER])
        self.assertIsNotNone(pol.handle(req(dhcpc.DISCOVER, mac=OTHER))[0])

    def test_first_mode_lock_from_the_sniffer_is_shared_with_the_server(self):
        pol = self.pol(mode="first", mac=None)
        self.assertTrue(pol.lock_first(SHARED.upper()))
        self.assertFalse(pol.lock_first(OTHER))
        self.assertIsNone(pol.handle(req(dhcpc.DISCOVER, mac=OTHER))[0])

    def test_fixed_mode_never_locks_to_someone_else(self):
        pol = self.pol()
        self.assertFalse(pol.lock_first(OTHER))
        self.assertEqual(pol.mac, SHARED)


def eth(src, dst, et, payload):
    mb = lambda m: bytes(int(x, 16) for x in m.split(":"))                  # noqa: E731
    return mb(dst) + mb(src) + struct.pack("!H", et) + payload


def arp(src, spa, tpa, op=1):
    mb = bytes(int(x, 16) for x in src.split(":"))
    return eth(src, "ff:ff:ff:ff:ff:ff", 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mb + socket.inet_aton(spa) + b"\0" * 6 + socket.inet_aton(tpa))


def ip4(src, sip, dip, proto, l4=b"\0" * 8, dst="aa:bb:cc:dd:ee:ff"):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, socket.inet_aton(sip), socket.inet_aton(dip))
    return eth(src, dst, 0x0800, hdr + l4)


def udp(sport, dport):
    return struct.pack("!HHHH", sport, dport, 8, 0)


class Frames(unittest.TestCase):
    def kinds(self, frame):
        cat, kind, src, concerns = F.classify(frame)
        return cat, kind, concerns

    def test_arp(self):
        self.assertEqual(self.kinds(arp(SHARED, "100.64.77.10", "100.64.77.10")), ("arp", "garp", True))
        self.assertEqual(self.kinds(arp(SHARED, "0.0.0.0", "100.64.77.10")), ("arp", "arp-probe", True))
        self.assertEqual(self.kinds(arp(SHARED, "100.64.77.10", "100.64.77.1")), ("arp", "arp-req", True))
        self.assertEqual(self.kinds(arp(SHARED, "100.64.77.10", "100.64.77.1", op=2)), ("arp", "arp-reply", True))
        self.assertEqual(self.kinds(arp(SHARED, "10.77.5.161", "10.77.5.165")), ("other", "arp-other", False))
        self.assertEqual(self.kinds(arp(SHARED, "10.77.5.161", "100.64.77.1")), ("arp", "arp-req", True))

    def test_ip(self):
        self.assertEqual(self.kinds(ip4(SHARED, "100.64.77.10", "203.0.113.10", 6)), ("ip", "ip", True))
        self.assertEqual(self.kinds(ip4(SHARED, "203.0.113.10", "100.64.77.10", 1)), ("ip", "ip", True))
        self.assertEqual(self.kinds(ip4(SHARED, "10.77.5.161", "10.77.5.165", 6)), ("other", "other", False))

    def test_dhcp_vrrp_multicast_and_ip6(self):
        self.assertEqual(self.kinds(ip4(SHARED, "0.0.0.0", "255.255.255.255", 17, udp(68, 67))), ("dhcp", "dhcp", True))
        self.assertEqual(self.kinds(ip4(SHARED, "100.64.77.1", "255.255.255.255", 17, udp(67, 68))), ("dhcpsrv", "dhcpsrv", False))
        self.assertEqual(self.kinds(ip4(SHARED, "100.64.77.10", "100.64.77.1", 17, udp(68, 67))), ("dhcp", "dhcp", True))     # a renewal is dhcp, not ip
        self.assertEqual(self.kinds(ip4(SHARED, "10.254.0.1", "224.0.0.18", 112)), ("vrrp", "vrrp", True))
        self.assertEqual(self.kinds(ip4(SHARED, "10.77.5.161", "224.0.0.251", 17, udp(5353, 5353))), ("mc4", "mc4", True))
        self.assertEqual(self.kinds(ip4(SHARED, "100.64.77.10", "224.0.0.252", 17, udp(50000, 5355))), ("mc4", "mc4", True))       # LLMNR from the pair's address
        self.assertEqual(self.kinds(ip4(OTHER, "10.77.5.254", "255.255.255.255", 17, udp(67, 68))), ("dhcpsrv", "dhcpsrv", False))   # the rig's DHCP server
        self.assertEqual(self.kinds(eth(SHARED, "33:33:00:00:00:01", 0x86DD, b"\0" * 40)), ("ip6", "ip6", False))
        self.assertEqual(self.kinds(b"\0" * 5), ("other", "short", False))


class Nft(unittest.TestCase):
    def test_counter_sets_parse(self):
        doc = {"nftables": [
            {"metainfo": {}},
            {"set": {"name": "c_dhcp", "elem": [{"elem": {"val": SHARED, "counter": {"packets": 7, "bytes": 1}}},
                                                 {"elem": {"val": OTHER.upper(), "counter": {"packets": 2, "bytes": 1}}}]}},
            {"set": {"name": "c_arp"}},
            {"set": {"name": "allowed", "elem": [SHARED]}},
            {"chain": {"name": "count"}}]}
        c = F.parse_nft_counters(doc)
        self.assertEqual(c["dhcp"], {SHARED: 7, OTHER: 2})
        self.assertEqual((c["arp"], c["drop"]), ({}, {}))
        self.assertEqual(F.parse_nft_allowed(doc), [SHARED])
        self.assertEqual(F.parse_nft_allowed({"nftables": []}), [])

    def test_the_ruleset_is_valid_nft(self):
        if not (shutil.which("unshare") and shutil.which("nft")):
            self.skipTest("needs unshare and nft")
        script = ("ip link add ispm type dummy && nft -c -f - <<'EOF'\n" + F.ruleset() + "EOF\n")
        cp = subprocess.run(["unshare", "-Urn", "sh", "-c", script], capture_output=True, text=True)
        if cp.returncode and ("Operation not permitted" in cp.stderr or "Unknown device type" in cp.stderr):
            self.skipTest("no unprivileged netns")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)

    def test_every_category_of_the_sniffer_has_a_set(self):
        self.assertEqual(set(F.CATS), {"dhcp", "dhcpsrv", "arp", "ip", "vrrp", "mc4", "ip6"})
        for c in F.CATS + ("drop",):
            self.assertIn(f"set c_{c} ", F.ruleset())


class Netheal(unittest.TestCase):
    """rig-netheal: the rendered script and units, and its decisions with shimmed curl/ip/arping/systemctl/journalctl/pgrep."""

    def setUp(self):
        import tempfile
        import netheal
        self.nh = netheal
        self.d = tempfile.mkdtemp(prefix="nh-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        self.calls = os.path.join(self.d, "calls")
        self.script = os.path.join(self.d, "netheal.sh")
        with open(self.script, "w") as fh:
            fh.write(netheal.files("10.77.5.160", "ci.invalid")[netheal.SCRIPT][0])

    def shim(self, name, body=""):
        p = os.path.join(self.bin, name)
        with open(p, "w") as fh:
            fh.write(f'#!/bin/sh\necho "{name} $*" >> {self.calls}\n{body}\n')
        os.chmod(p, 0o755)

    def run_it(self, ci_ok=True, errors=0, busy=False, default="default via 10.77.5.1 dev ens18", onlink=True, timers=False, add_ok=True,
               grace="600"):
        self.shim("curl", "exit 0" if ci_ok else "exit 7")
        get = "10.77.5.1 dev ens18 src 10.77.5.160 uid 0" if onlink else "exit 2"
        self.shim("ip", f"""case "$*" in
  "-4 route show default") echo "{default}" ;;
  "-4 route get 10.77.5.1") {"echo '" + get + "'" if onlink else get} ;;
  "-4 route add default via 10.77.5.1") {"exit 0" if add_ok else "exit 2"} ;;
esac""")
        self.shim("arping")
        self.shim("systemctl", 'case "$1" in is-active) ' + ("exit 0" if timers else "exit 3") + " ;; esac")
        self.shim("journalctl", "".join('echo "failed to fetch task"\n' for _ in range(errors)) or "true")
        self.shim("pgrep", "exit 0" if busy else "exit 1")
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], NETHEAL_LOG=os.path.join(self.d, "log"),
                   NETHEAL_FAIL=os.path.join(self.d, "fail"), NETHEAL_NOGW=os.path.join(self.d, "nogw"), NETHEAL_GRACE=grace)
        subprocess.run(["sh", self.script], env=env, check=True)

    def age_nogw(self, seconds):
        """Pretend the default route went missing `seconds` ago."""
        p = os.path.join(self.d, "nogw")
        with open(p) as fh:
            since = int(fh.read())
        with open(p, "w") as fh:
            fh.write(str(since - seconds))

    def log_text(self):
        try:
            with open(os.path.join(self.d, "log")) as fh:
                return fh.read()
        except OSError:
            return ""

    def called(self):
        try:
            with open(self.calls) as fh:
                return fh.read()
        except OSError:
            return ""

    def test_rendered_files(self):
        f = self.nh.files("10.77.5.161", "ci.example")
        text = f[self.nh.SCRIPT][0]
        self.assertIn('IP="${NETHEAL_IP:-10.77.5.161}"', text)
        self.assertIn("https://ci.example/", text)
        self.assertEqual(subprocess.run(["sh", "-n", self.script]).returncode, 0)
        timer = f["/etc/systemd/system/rig-netheal.timer"][0]
        self.assertIn("OnUnitActiveSec=2min", timer)
        self.assertIn("WantedBy=timers.target", timer)
        self.assertIn("ExecStart=/bin/sh /var/lib/dmz-rig/netheal.sh", f["/etc/systemd/system/rig-netheal.service"][0])
        self.assertIn('GW="${NETHEAL_GW:-10.77.5.1}"', text)
        for banned in ("nft", "route del", "route flush", "route replace", "ip rule", "systemctl stop", "systemctl start", "reboot"):
            self.assertNotIn(banned, text)                         # it never touches the firewall, removes a route or drives the dead-man timer
        self.assertEqual(text.count("route add"), 1)               # its one route change: a default route where there is none

    def test_a_missing_default_route_is_restored_after_the_grace(self):
        self.run_it(default="", ci_ok=False)
        self.assertNotIn("route add", self.called())               # the first sight only starts the grace
        self.assertIn("adding default via 10.77.5.1 in 600s", self.log_text())
        self.age_nogw(300)
        self.run_it(default="", ci_ok=False)
        self.assertNotIn("route add", self.called())               # still inside the grace
        self.age_nogw(301)
        self.run_it(default="", ci_ok=False)
        self.assertIn("ip -4 route add default via 10.77.5.1", self.called())
        self.assertRegex(self.log_text(), r"RESTORED: no IPv4 default route for 60\ds, added default via 10\.77\.5\.1")
        self.assertFalse(os.path.exists(os.path.join(self.d, "nogw")))

    def test_a_route_that_comes_back_ends_the_grace(self):
        self.run_it(default="", ci_ok=False)
        self.run_it()
        self.assertIn("back by itself", self.log_text())
        self.assertFalse(os.path.exists(os.path.join(self.d, "nogw")))
        self.assertNotIn("route add", self.called())

    def test_never_while_someone_owns_the_network(self):
        for kw in ({"timers": True}, {"busy": True}):              # rig-deadman / dmz-takeover-rollback armed; a suite, flow or playbook runs
            with self.subTest(**kw):
                self.run_it(default="", ci_ok=False, grace="0", **kw)
                self.run_it(default="", ci_ok=False, grace="0", **kw)
                self.assertNotIn("route add", self.called())
                self.assertFalse(os.path.exists(os.path.join(self.d, "nogw")))

    def test_a_default_via_another_gateway_is_left_alone(self):
        self.run_it(default="default via 10.77.2.1 dev ens18 proto dhcp metric 100", grace="0")
        self.run_it(default="default via 10.77.2.1 dev ens18 proto dhcp metric 100", grace="0")
        self.assertNotIn("route add", self.called())
        self.assertEqual(self.log_text(), "")

    def test_a_gateway_off_link_or_a_failed_add_waits_another_grace(self):
        self.run_it(default="", ci_ok=False, grace="0")
        self.run_it(default="", ci_ok=False, grace="0", onlink=False)
        self.assertNotIn("route add", self.called())
        self.assertIn("is not on a connected network", self.log_text())
        self.assertTrue(os.path.exists(os.path.join(self.d, "nogw")))
        self.run_it(default="", ci_ok=False, grace="0", add_ok=False)
        self.assertIn("adding default via 10.77.5.1 failed", self.log_text())
        self.assertTrue(os.path.exists(os.path.join(self.d, "nogw")))

    def test_one_failure_waits_two_failures_act(self):
        self.run_it(ci_ok=False)
        self.assertNotIn("neigh flush", self.called())
        self.run_it(ci_ok=False)
        self.assertIn("ip neigh flush dev ens18", self.called())
        self.assertIn("arping -U -c 3 -I ens18 10.77.5.160", self.called())
        self.run_it(ci_ok=False)                                    # the counter starts again after acting
        self.assertEqual(self.called().count("neigh flush"), 1)
        with open(os.path.join(self.d, "log")) as fh:
            self.assertRegex(fh.read(), r"\d{4}-\d\d-\d\dT[\d:]+Z netheal: CI .* unreachable twice")

    def test_a_success_resets_the_count(self):
        self.run_it(ci_ok=False)
        self.run_it(ci_ok=True)
        self.run_it(ci_ok=False)
        self.assertNotIn("neigh flush", self.called())

    def test_the_runner_is_restarted_only_when_idle_polling_fails(self):
        self.run_it(errors=4)
        self.assertNotIn("restart forgejo-runner", self.called())
        self.run_it(errors=6, busy=True)                            # an ansible-playbook or suite process runs: never kill a job
        self.assertNotIn("restart forgejo-runner", self.called())
        self.run_it(errors=6)
        self.assertIn("systemctl restart forgejo-runner", self.called())

    def test_install_is_idempotent(self):
        calls = []
        outs = {"is-enabled": "enabled", "is-active": "active"}

        def sh(cmd, *a, **k):
            calls.append(cmd)
            return 0, next((v for key, v in outs.items() if key in cmd), "")

        old = (self.nh.STATE, self.nh.SCRIPT, self.nh.UNIT_DIR)
        self.nh.STATE, self.nh.SCRIPT, self.nh.UNIT_DIR = self.d, os.path.join(self.d, "n.sh"), self.d
        self.addCleanup(lambda: (setattr(self.nh, "STATE", old[0]), setattr(self.nh, "SCRIPT", old[1]), setattr(self.nh, "UNIT_DIR", old[2])))
        self.assertTrue(self.nh.install("10.77.5.160", sh))
        self.assertIn("systemctl enable --now rig-netheal.timer", calls)
        calls.clear()
        self.assertFalse(self.nh.install("10.77.5.160", sh))
        self.assertNotIn("systemctl enable --now rig-netheal.timer", calls)
        self.assertNotIn("systemctl daemon-reload", calls)


def lab_ok():
    if not all(shutil.which(x) for x in ("unshare", "ip", "nft", "arping", "ping")):
        return False
    cp = subprocess.run(["unshare", "-Urnm", "sh", "-c", "mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip netns add t && "
                         "ip link add va type veth peer name vb && ip link add mv link va type macvlan"], capture_output=True)
    return cp.returncode == 0


@unittest.skipUnless(lab_ok(), "needs unprivileged user+net+mount namespaces, ip (macvlan), nft, arping")
class Lab(unittest.TestCase):
    def test_the_fixture_in_a_namespace_lab(self):
        cp = subprocess.run(["unshare", "-Urnm", sys.executable, os.path.join(RIG, "lab_ispfix.py")], capture_output=True, text=True, timeout=300)
        out = cp.stdout + cp.stderr
        self.assertNotIn("FAIL ", out, out)
        self.assertEqual(cp.returncode, 0, out)
        self.assertGreaterEqual(out.count("OK "), 30, out)

    def test_phase_w_sw0_fixture_and_the_cliw_checks_in_a_namespace_lab(self):
        cp = subprocess.run(["unshare", "-Urnm", sys.executable, os.path.join(RIG, "lab_suite_w.py")], capture_output=True, text=True, timeout=300)
        out = cp.stdout + cp.stderr
        self.assertNotIn("FAIL ", out, out)
        self.assertEqual(cp.returncode, 0, out)
        self.assertGreaterEqual(out.count("OK "), 8, out)


if __name__ == "__main__":
    unittest.main()
