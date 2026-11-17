#!/usr/bin/env python3
"""Self-test of the fake ISP gateway (ispfix.py) against real kernel networking. Run INSIDE `unshare -Urnm` (tests/test_rig_ispfix.py does):

    main namespace = "cliw" (NIC ens18) -- ns sw (a bridge) -- ns n1, ns n2: the two nodes of the pair (NIC ens18 each)
    ns net behind cliw (the "internet": 10.200.0.2, one service)

The same MAC leaves the pair from two places one after the other (a macvlan `wan0` in n1, then in n2), a foreign MAC tries DHCP and ARP,
INIT-REBOOT and a wrong address are tried, `mode: first` is run both ways. Prints `OK name` / `FAIL name detail` lines."""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dhcpc  # noqa: E402
import ispfix as F  # noqa: E402
import suitelib as L  # noqa: E402

SHARED, FOREIGN = "02:dd:7a:00:11:99", "02:77:5a:00:00:66"
import tempfile  # noqa: E402
STATE = tempfile.mkdtemp(prefix="ispfix-lab-")      # per run: two runs at once (two agents, CI) must not share a state dir
bad = 0
PROCS = []


def sh(cmd, check=True):
    cp = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and cp.returncode:
        raise RuntimeError(f"{cmd}: {cp.stdout}{cp.stderr}")
    return (cp.stdout + cp.stderr).strip()


def check(name, cond, detail=""):
    global bad
    print(("OK " if cond else "FAIL ") + name + ("" if cond else f" {detail}"), flush=True)
    bad += not cond


def ispfix(*args):
    cp = subprocess.run([sys.executable, os.path.join(HERE, "ispfix.py"), "--no-systemd", "--state", STATE] + list(args),
                        capture_output=True, text=True, timeout=60)
    return cp.returncode, (cp.stdout + cp.stderr).strip()


def status():
    rc, out = ispfix("status")
    return json.loads(out.splitlines()[-1])


def build():
    sh("mount -t tmpfs tmpfs /run; mkdir -p /run/netns; mkdir -p " + STATE)
    # no IPv6 anywhere before a link exists (the real nodes have it off on the underlay, R-SW-3): neighbour discovery frames would otherwise land in
    # the fixture's ip6 counters at random moments and fail the "counters are zero" checks
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    for n in ("sw", "n1", "n2", "net"):
        sh(f"ip netns add {n}; ip -n {n} link set lo up")
        sh(f"ip netns exec {n} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    sh("ip -n sw link add br0 type bridge; ip -n sw link set br0 up")
    for end, ns in (("ens18", None), ("n1", "n1"), ("n2", "n2")):
        peer = f"p{end[-1]}"
        if ns:
            sh(f"ip link add ens18 netns {ns} type veth peer name {peer} netns sw")
            sh(f"ip -n {ns} link set ens18 up")
        else:
            sh(f"ip link add ens18 type veth peer name {peer} netns sw")
            sh("ip link set ens18 up; ip addr add 10.77.5.165/24 dev ens18")
        sh(f"ip -n sw link set {peer} master br0 up")
    # the nodes' rig addresses (hosta = n1, hostb = n2)
    sh("ip -n n1 addr add 10.77.5.160/24 dev ens18; ip -n n2 addr add 10.77.5.161/24 dev ens18")
    sh("ip link add up0 type veth peer name up1 netns net; ip addr add 10.200.0.1/24 dev up0; ip link set up0 up")
    sh("ip -n net addr add 10.200.0.2/24 dev up1; ip -n net link set up1 up; ip -n net route add default via 10.200.0.1")


def spawn(ns, *args):
    p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable] + list(args), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p)


def wan_up(ns, mac, name="wan0", addr=None):
    sh(f"ip -n {ns} link add {name} link ens18 address {mac} type macvlan mode private; ip -n {ns} link set {name} up")
    if addr:
        sh(f"ip -n {ns} addr add {addr} dev {name}")


def lease_in(ns, mac, dev="wan0", **kw):
    with F.in_ns(ns):
        return dhcpc.discover_request(dev, mac, timeout=3, **kw)


def total(st, cat, mac):
    return (st["nft"][cat] or {}).get(mac, 0)


def main():
    build()
    spawn("net", os.path.join(HERE, "coord.py"), "--no-ctl", "--bind", "10.200.0.2", "--name", "inet", "--http", "8083")
    fwd0 = sh("sysctl -n net.ipv4.ip_forward")      # a new network namespace inherits the host's value on kernel 7.x (it was always 0 before): compare with what it was
    rc, out = ispfix("setup", "--mode", "fixed", "--mac", SHARED, "--nic", "ens18")
    check("setup", rc == 0, out)
    check("namespace", "ispm" in sh("ip -n isp -br addr") and "100.64.77.1/24" in sh("ip -n isp -br addr"))
    check("cliw-untouched", "10.77.5.165/24" in sh("ip -br addr show ens18") and "100.64.77" not in sh("ip -br addr show ens18"))
    rc, out = ispfix("selftest")
    check("selftest", rc == 0, out)
    st = status()
    check("selftest-reset", sum(sum(v.values()) for v in st["nft"].values()) == 0 and st["dhcp"] == [], json.dumps(st)[:300])
    check("allowed-set", st["allowed"] == [SHARED], st["allowed"])

    # --- the active node: n1 holds wan0 with the shared MAC
    wan_up("n1", SHARED)
    ls = lease_in("n1", SHARED, hostname="rig-hosta")
    check("lease", ls.ip == F.LEASE_IP and ls.router == [F.GW] and ls.lease_time == 600 and ls.prefix == 24 and ls.t1 == 300, repr(ls))
    sh(f"ip -n n1 addr add {ls.ip}/24 dev wan0; ip -n n1 route add default via {F.GW}")
    check("ping-gw", "0% packet loss" in sh(f"ip netns exec n1 ping -n -c2 -W1 {F.GW}", check=False))
    with F.in_ns("n1"):
        j = L.http_json(F.SVC_IP, 8081, timeout=3)
        k = L.http_json("10.200.0.2", 8083, timeout=3)
    check("service-sees-wan-address", (j or {}).get("client") == F.LEASE_IP, j)
    check("forward-and-masquerade", (k or {}).get("client") == "10.200.0.1", f"{k} (the root namespace masquerades 100.64.77.0/24 only towards the rest)")
    with F.in_ns("n1"):
        rl = dhcpc.renew(ls)
    check("renew", rl.ip == F.LEASE_IP)
    with F.in_ns("n1"):
        ir = dhcpc.request("wan0", SHARED, ip=F.LEASE_IP, timeout=3)
    check("init-reboot-ack", ir.ip == F.LEASE_IP)
    try:
        with F.in_ns("n1"):
            dhcpc.request("wan0", SHARED, ip="100.64.77.99", timeout=3)
        check("wrong-address-nak", False, "an ACK for a wrong address")
    except dhcpc.DhcpError as ex:
        check("wrong-address-nak", "NAK" in str(ex), str(ex))
    st = status()
    variants = [(e["variant"] if e["msg"] == "REQUEST" else e["msg"], e["reply"]) for e in st["dhcp"]]
    check("dhcp-log", ("init-reboot", "ACK") in variants and ("init-reboot", "NAK") in variants and ("renew", "ACK") in variants
          and ("DISCOVER", "OFFER") in variants and ("selecting", "ACK") in variants, variants)

    # --- the pivot: the same MAC from the other node, gratuitous ARPs counted
    ispfix("reset-counters")
    sh("ip -n n1 link del wan0")
    wan_up("n2", SHARED, addr=f"{F.LEASE_IP}/24")
    with F.in_ns("n2"):
        ir = dhcpc.request("wan0", SHARED, ip=F.LEASE_IP, timeout=3)
    check("pivot-init-reboot", ir.ip == F.LEASE_IP)
    for _ in range(4):
        sh(f"ip netns exec n2 arping -U -c 1 -I wan0 {F.LEASE_IP}", check=False)
        time.sleep(0.3)
    time.sleep(0.6)
    st = status()
    garp = st["sniff"].get("garp", {}).get(SHARED, 0)
    check("garp-counted", garp == 4, f"{garp} gratuitous ARPs from the shared MAC: {st['sniff']}")
    check("one-dhcp-exchange", len([e for e in st["dhcp"] if e["reply"] == "ACK"]) == 1, st["dhcp"])
    nm = sum(st["sniff"].get(k, {}).get(SHARED, 0) for k in ("garp", "arp-req", "arp-reply", "arp-probe"))
    check("nft-and-sniffer-agree", total(st, "arp", SHARED) == nm and nm >= 4, f"nft {st['nft']['arp']}, sniffer {st['sniff']}")
    check("shared-not-dropped", total(st, "drop", SHARED) == 0 and not st["nft"]["drop"], st["nft"]["drop"])

    # --- ARP flux: who-has from the fixture's side (hosta = n1, hostb = n2 holds wan0 now; LAN addresses on dummies)
    import suite_w as W
    sh("ip -n n1 link add lan0 type dummy; ip -n n1 link set lan0 up; ip -n n1 addr add 192.168.17.2/24 dev lan0")
    sh("ip -n n2 link add lan0 type dummy; ip -n n2 link set lan0 up; ip -n n2 addr add 192.168.17.3/24 dev lan0; ip -n n2 addr add 192.168.17.1/24 dev lan0")
    phys = [json.loads(sh(f"ip -n {n} -j link show ens18"))[0]["address"] for n in ("n1", "n2")]

    def who():
        rc, out = ispfix("arpwho", *W.arp_who_addrs())
        return json.loads(out.splitlines()[-1])

    res = who()
    probs = W.arp_who_problems(res, phys, SHARED)
    check("arp-flux-is-caught", len(probs) >= 3 and res[L.ip_of("hostb")] == sorted([SHARED, phys[1]]) and res["192.168.17.3"],
          (res, probs))      # arp_ignore=0: wan0 answers for the rig address, the physical NIC for the LAN addresses (the WAN address only passes rp_filter sometimes)
    for ns in ("n1", "n2"):
        sh(f"ip netns exec {ns} sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.ens18.arp_ignore=1 "
           "net.ipv4.conf.ens18.arp_announce=2")
    sh("ip netns exec n2 sysctl -qw net.ipv4.conf.wan0.arp_ignore=1 net.ipv4.conf.wan0.arp_announce=2")
    ispfix("reset-counters")                  # the flux made the nodes' physical NICs talk about the ISP subnet: counted, dropped: start clean
    res = who()
    check("arp-flux-fixed", W.arp_who_problems(res, phys, SHARED) == [], (res, W.arp_who_problems(res, phys, SHARED)))
    check("arp-probe-leaves-no-neighbours", sh("ip -n isp neigh show dev ispm") == "", sh("ip -n isp neigh show dev ispm"))
    check("arp-probe-is-not-a-foreign-mac", not status()["nft"]["drop"], status()["nft"]["drop"])

    # --- rig-netheal: a gateway that kept the shared MAC for hosta's address is corrected by the timer's ARP step
    import netheal
    script = os.path.join(STATE, "netheal.sh")
    open(script, "w").write(netheal.files("10.77.5.160", "ci.invalid")[netheal.SCRIPT][0])
    sh(f"ip neigh replace 10.77.5.160 lladdr {SHARED} dev ens18 nud stale")
    env = f"NETHEAL_LOG={STATE}/netheal.log NETHEAL_FAIL={STATE}/netheal.fail NETHEAL_NIC=ens18 NETHEAL_IP=10.77.5.160 NETHEAL_URL=http://127.0.0.1:9/"
    sh(f"ip netns exec n1 env {env} sh {script}")
    once = sh("ip neigh show 10.77.5.160")
    sh(f"ip netns exec n1 env {env} sh {script}")
    after = sh("ip neigh show 10.77.5.160")
    check("netheal-waits-for-the-second-failure", SHARED in once, once)
    check("netheal-corrects-the-gateways-neighbour", phys[0] in after and SHARED not in after, after)
    check("netheal-logs", "unreachable twice" in open(f"{STATE}/netheal.log").read(), open(f"{STATE}/netheal.log").read())

    # --- a foreign MAC: DHCP and ARP are counted, dropped, never answered
    ispfix("reset-counters")
    sh(f"ip -n n2 link add fm0 link ens18 address {FOREIGN} type macvlan mode private; ip -n n2 link set fm0 up; ip -n n2 addr add 100.64.77.77/24 dev fm0")
    try:
        with F.in_ns("n2"):
            dhcpc.discover("fm0", FOREIGN, timeout=2)
        check("foreign-dhcp-unanswered", False, "an OFFER for a foreign MAC")
    except dhcpc.NoReply:
        check("foreign-dhcp-unanswered", True)
    out = sh(f"ip netns exec n2 ping -n -c2 -W1 -I fm0 {F.GW}", check=False)
    check("foreign-ping-fails", "100% packet loss" in out, out)
    time.sleep(0.5)
    st = status()
    check("foreign-counted", total(st, "dhcp", FOREIGN) >= 1 and total(st, "arp", FOREIGN) >= 1, st["nft"])
    check("foreign-dropped", total(st, "drop", FOREIGN) >= 2 and total(st, "drop", SHARED) == 0, st["nft"]["drop"])
    # chaddr of another client behind the allowed L2 MAC: ignored by the server itself
    try:
        with F.in_ns("n2"):
            dhcpc.discover("wan0", FOREIGN, timeout=2)
        check("foreign-chaddr-ignored", False, "an OFFER")
    except dhcpc.NoReply:
        st = status()
        check("foreign-chaddr-ignored", any("not the allowed MAC" in e.get("why", "") for e in st["dhcp"]), st["dhcp"])

    # --- vrrp and multicast are counted per MAC
    ispfix("reset-counters")
    sh("ip -n n2 link add vl0 link ens18 address 02:77:5a:00:00:77 type macvlan mode private; ip -n n2 link set vl0 up; ip -n n2 addr add 10.77.5.99/24 dev vl0")
    mc = ("import socket,struct\ns=socket.socket(socket.AF_INET,socket.SOCK_RAW,112)\n"
          "s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('10.77.5.99'))\n"
          "s.sendto(b'\\x21\\x11\\x64\\x01\\x00\\x01\\xba\\x52\\x0a\\x00\\x00\\x01',('224.0.0.18',0))\n"
          "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nu.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('10.77.5.99'))\n"
          "u.sendto(b'x',('224.0.0.251',5353))\n")
    sh(f"ip netns exec n2 {sys.executable} -c \"{mc}\"")
    time.sleep(0.5)
    st = status()
    check("vrrp-counted", total(st, "vrrp", "02:77:5a:00:00:77") == 1, st["nft"]["vrrp"])
    check("multicast-counted", total(st, "mc4", "02:77:5a:00:00:77") >= 1, st["nft"]["mc4"])
    check("outside-subnet-not-dropped", not st["nft"]["drop"] or total(st, "drop", "02:77:5a:00:00:77") >= 2, st["nft"]["drop"])
    # LLMNR from the shared MAC's own subnet address is multicast first (it must not vanish into the "ip" counter)
    ispfix("reset-counters")
    mc2 = ("import socket\nu=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
           f"u.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'wan0')\nu.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('{F.LEASE_IP}'))\n"
           f"u.bind(('{F.LEASE_IP}',0))\nu.sendto(b'x',('224.0.0.252',5355))\n")
    sh(f"ip netns exec n2 {sys.executable} -c \"{mc2}\"")
    # another DHCP server on the wire (the rig's client-net server) answers a broadcast: reported apart, not a second MAC talking to the ISP
    srv = ("import socket\nu=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nu.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)\n"
           "u.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'vl0')\nu.bind(('10.77.5.99',67))\nu.sendto(b'x'*240,('255.255.255.255',68))\n")
    sh(f"ip netns exec n2 {sys.executable} -c \"{srv}\"")
    time.sleep(0.5)
    st = status()
    check("multicast-from-the-shared-mac-counted", total(st, "mc4", SHARED) >= 1 and total(st, "ip", SHARED) == 0, (st["nft"]["mc4"], st["nft"]["ip"]))
    check("dhcp-server-reply-reported-apart", total(st, "dhcpsrv", "02:77:5a:00:00:77") == 1 and not st["nft"]["dhcp"] and not st["nft"]["drop"],
          (st["nft"]["dhcpsrv"], st["nft"]["dhcp"], st["nft"]["drop"]))
    sh("ip -n n2 link del vl0")

    # --- mode first: the first MAC to speak wins, the other is shut out
    rc, out = ispfix("setup", "--mode", "first", "--nic", "ens18")
    check("setup-first", rc == 0, out)
    check("first-unlocked", status()["locked"] is None and status()["allowed"] == [])
    sh("ip -n n2 link del wan0")
    wan_up("n1", SHARED, addr=f"{F.LEASE_IP}/24")
    sh(f"ip netns exec n1 arping -U -c 1 -I wan0 {F.LEASE_IP}", check=False)
    time.sleep(0.5)
    st = status()
    check("first-locks-shared", st["locked"] == SHARED and st["allowed"] == [SHARED], (st["locked"], st["allowed"]))
    out = sh(f"ip netns exec n2 ping -n -c2 -W1 -I fm0 {F.GW}", check=False)
    time.sleep(0.4)
    st = status()
    check("first-foreign-dropped", "100% packet loss" in out and total(st, "drop", FOREIGN) >= 2 and total(st, "drop", SHARED) == 0,
          (out[-80:], st["nft"]["drop"]))
    ls = lease_in("n1", SHARED)
    check("first-shared-leases", ls.ip == F.LEASE_IP)
    sh("ip -n n1 link del wan0")
    rc, out = ispfix("setup", "--mode", "first", "--nic", "ens18")
    # a second setup rebuilds the fixture's side of the wire: the foreign host's macvlan is made again on the new lower device (a macvlan whose lower device was
    # torn down and recreated carries no traffic on the 7.3 kernel; the older ones let a stale one through)
    sh(f"ip -n n2 link del fm0; ip -n n2 link add fm0 link ens18 address {FOREIGN} type macvlan mode private; ip -n n2 link set fm0 up; ip -n n2 addr add 100.64.77.77/24 dev fm0", check=False)
    out = sh(f"ip netns exec n2 ping -n -c1 -W1 -I fm0 {F.GW}", check=False)
    time.sleep(0.4)
    st = status()
    check("first-locks-foreign-when-first", st["locked"] == FOREIGN and "1 received" in out, (st["locked"], out[-100:]))   # the first frame itself passes
    wan_up("n1", SHARED)
    try:
        lease_in("n1", SHARED)
        check("first-late-shared-dropped", False, "a lease for the second MAC")
    except dhcpc.NoReply:
        st = status()
        check("first-late-shared-dropped", total(st, "drop", SHARED) >= 1, st["nft"]["drop"])

    rc, out = ispfix("teardown")
    check("teardown", rc == 0 and "isp" not in sh("ip netns list") and not os.path.exists(f"{STATE}/ctl.sock"), out)
    check("ip-forward-restored", sh("sysctl -n net.ipv4.ip_forward") == fwd0, f"{sh('sysctl -n net.ipv4.ip_forward')} (was {fwd0})")
    for p in PROCS:
        p.kill()
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
