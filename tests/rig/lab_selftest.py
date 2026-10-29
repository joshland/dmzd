#!/usr/bin/env python3
"""Self-test of the rig suite's probes against real kernel networking. Run INSIDE `unshare -Urnm` (see
tests/test_rig_suite.py): a client namespace, a firewall namespace (NAT, DNAT, forwarding), a WAN namespace
with the coordinator's services, a stub DHCP server. Prints `OK name` / `FAIL name detail` lines."""
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dhcpc  # noqa: E402
import suitelib as L  # noqa: E402

PROCS = []
bad = 0


def sh(cmd, check=True):
    cp = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and cp.returncode:
        raise RuntimeError(f"{cmd}: {cp.stdout}{cp.stderr}")
    return cp.stdout


def check(name, cond, detail=""):
    global bad
    print(("OK " if cond else "FAIL ") + name + ("" if cond else f" {detail}"), flush=True)
    bad += not cond


def build():
    sh("mount -t tmpfs tmpfs /run; mkdir -p /run/netns; mount -t tmpfs tmpfs /etc")
    for n in ("lan", "dut", "wan"):
        sh(f"ip netns add {n}; ip -n {n} link set lo up")
    sh("ip link add vc type veth peer name vd1; ip link set vc netns lan; ip link set vd1 netns dut")
    sh("ip link add vd2 type veth peer name vw; ip link set vd2 netns dut; ip link set vw netns wan")
    sh("ip -n lan link set vc up; ip -n dut link set vd1 up")
    sh("ip -n dut addr add 192.168.17.1/24 dev vd1; ip -n dut addr add 10.77.5.160/24 dev vd2; ip -n dut link set vd2 up")
    sh("ip -n wan addr add 10.77.5.165/24 dev vw; ip -n wan link set vw up")
    sh("ip -n wan route add 192.168.17.0/24 via 10.77.5.160")
    sh("ip netns exec dut sysctl -qw net.ipv4.ip_forward=1")
    sh("""ip netns exec dut nft -f - <<'NFT'
table inet t {
 chain pre { type nat hook prerouting priority dstnat; iifname "vd2" tcp dport 8080 dnat ip to 192.168.17.50:80; }
 chain post { type nat hook postrouting priority srcnat; oifname "vd2" masquerade; }
}
NFT""")


def spawn(ns, *args):
    p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable] + list(args), stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    PROCS.append(p)


class FakeDhcp(threading.Thread):
    """Answers DISCOVER/REQUEST on vd1 in the dut namespace from a pool of 3; reservation for one MAC."""

    def __init__(self):
        super().__init__(daemon=True)
        self.pool = ["192.168.17.100", "192.168.17.101", "192.168.17.102"]
        self.leases = {}
        self.ready = threading.Event()

    def run(self):
        with L.in_ns("dut"):
            s = dhcpc._sock("vd1", bind=False)
            s.bind(("0.0.0.0", 67))
            self.ready.set()
            while True:
                data, _ = s.recvfrom(4096)
                p = dhcpc.parse(data)
                mac = p["chaddr"]
                if p["type"] == dhcpc.DISCOVER:
                    ip = "192.168.17.50" if mac == "02:00:00:cc:00:01" else self.leases.get(mac) or (self.pool.pop(0) if self.pool else None)
                    if not ip:
                        continue
                    self.leases[mac] = ip
                    self.reply(s, p, dhcpc.OFFER, ip)
                elif p["type"] == dhcpc.REQUEST and mac in self.leases:
                    self.reply(s, p, dhcpc.ACK, self.leases[mac])
                elif p["type"] == dhcpc.RELEASE:
                    self.leases.pop(mac, None)

    def reply(self, s, req, typ, ip):
        import struct
        opts = bytes([53, 1, typ, 54, 4]) + socket.inet_aton("192.168.17.1") + bytes([1, 4]) + socket.inet_aton("255.255.255.0") \
            + bytes([3, 4]) + socket.inet_aton("192.168.17.1") + bytes([6, 4]) + socket.inet_aton("192.168.17.1") \
            + bytes([15, 9]) + b"iso1.test\0"[:9] + bytes([51, 4]) + struct.pack("!I", 600) + bytes([58, 4]) + struct.pack("!I", 300) + b"\xff"
        pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, req["xid"], 0, 0x8000, b"\0" * 4,
                          socket.inet_aton(ip), socket.inet_aton("192.168.17.1"), b"\0" * 4,
                          dhcpc.mac_bytes(req["chaddr"]).ljust(16, b"\0"), b"", b"") + dhcpc.MAGIC + opts
        s.sendto(pkt, ("255.255.255.255", 68))


def main():
    build()
    # the client NIC is unaddressed until it has a lease, like the rig
    spawn("wan", os.path.join(HERE, "coord.py"), "--bind", "10.77.5.165", "--name", "cliw")
    time.sleep(1)
    fd = FakeDhcp()
    fd.start()
    fd.ready.wait(5)
    with L.in_ns("lan"):
        ls = dhcpc.discover_request("vc", "02:00:00:cc:00:01", hostname="client1")
    check("dhcp.reserved", ls.ip == "192.168.17.50" and ls.router == ["192.168.17.1"] and ls.domain == "iso1.test"
          and ls.lease_time == 600 and ls.prefix == 24, repr(ls))
    c = L.Client("cli1", L.Tests("T", "cli1"), nic="vc")
    c.configure(ls)
    sh("ip -n lan route show")
    check("client.route", "default via 192.168.17.1" in sh("ip -n lan route show"))
    check("client.resolv", os.path.exists("/etc/netns/lan/resolv.conf"))
    spawn("lan", os.path.join(HERE, "coord.py"), "--no-ctl", "--bind", "192.168.17.50", "--name", "cli1",
          "--http", "80", "--tcp", "9000", "--udp", "5353", "--hold", "9002")
    time.sleep(1)
    with L.in_ns("lan"):
        r = dhcpc.renew(ls)
        check("dhcp.renew", r.ip == ls.ip)
        got = []
        for i in range(2, 9):
            try:
                got.append(dhcpc.discover_request("vc", dhcpc.random_mac(i), timeout=1))
            except dhcpc.NoReply:
                got.append(None)
        check("dhcp.exhaust", [g is not None for g in got].count(True) == 3 and got[-1] is None, str(got))
        dhcpc.release(got[0])
    # unicast DISCOVER to a server that does not answer
    try:
        with L.in_ns("wan"):
            dhcpc.discover(None, dhcpc.random_mac(), server_ip="10.77.5.160", timeout=1)
        check("dhcp.unicast-noreply", False, "answered")
    except dhcpc.NoReply:
        check("dhcp.unicast-noreply", True)
    # NAT probes
    j = L.http_json("10.77.5.165", 8081, ns="lan")
    check("F1.http", j and j["client"] == "10.77.5.160", str(j))
    check("F1.udp", (L.udp_echo("10.77.5.165", 9001, ns="lan") or "").split()[1:2] == ["10.77.5.160"])
    check("F1.banner", (L.tcp_banner("10.77.5.165", 9000, ns="lan") or "").endswith("10.77.5.160"))
    j = L.http_json("10.77.5.160", 8080, ns="wan")
    check("F3.forward", j and j["service"] == "cli1" and j["client"] == "10.77.5.165", str(j))
    check("F11.closed", L.tcp_probe("10.77.5.160", 8443, ns="wan", timeout=1) == "refused")
    check("ping", L.ping_stats("10.77.5.165", 3, ns="lan")[1] == 3)
    check("nping", L.nping("--tcp-connect -p 8081 -c 2 10.77.5.165", ns="lan")[1] >= 0)
    # long flow + prober
    sys.path.insert(0, HERE)
    import suite_a
    suite_a.WEB = "10.77.5.165"
    fl = suite_a.LongFlow("lan")
    fl.start()
    pr = L.Prober(lambda: (L.http_json("10.77.5.165", 8081, timeout=1) or {}).get("client"), 0.1, ns="lan")
    pr.start()
    time.sleep(5)
    # an atomic reload of the same rules keeps NATed flows (what the role's `nft -f` does)
    sh("""ip netns exec dut nft -f - <<'NFT'
flush table inet t
table inet t {
 chain pre { type nat hook prerouting priority dstnat; iifname "vd2" tcp dport 8080 dnat ip to 192.168.17.50:80; }
 chain post { type nat hook postrouting priority srcnat; oifname "vd2" masquerade; }
}
NFT""")
    time.sleep(2)
    sh("ip -n dut link set vd1 down")
    time.sleep(2)
    sh("ip -n dut link set vd1 up")
    time.sleep(3)
    pr.stop()
    pr.join(3)
    fl.stop()
    fl.join(5)
    check("longflow.survives-reload", not fl.failed and fl.sent >= 3, f"{fl.sent} {fl.failed}")
    check("prober.outage", pr.outages() and 1.0 < max(l for _, l in pr.outages()) < 6, str(pr.outages()))
    # coordinator barrier through the wan namespace
    sy_t = L.Tests("T", "x")
    sys.path.insert(0, HERE)
    import coord
    res = {}

    def part(name):
        with L.in_ns("lan"):
            s = L.Sync("T", name, ["a", "b", "c"], sy_t, host="10.77.5.165", timeout=20)
            res[name] = s.barrier("go", 20)

    ths = [threading.Thread(target=part, args=(n,)) for n in ("a", "b")]
    [t.start() for t in ths]
    time.sleep(1)
    with L.in_ns("lan"):
        L.Sync("T", "c", ["a", "b", "c"], sy_t, host="10.77.5.165").dead()
    [t.join(10) for t in ths]
    check("coord.barrier-with-dead", res == {"a": True, "b": True}, str(res))
    for p in PROCS:
        p.terminate()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
