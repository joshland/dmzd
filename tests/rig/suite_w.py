#!/usr/bin/env python3
"""Phase W: HA with a shared WAN port (docs/spec/shared-wan.md, docs/ci/TEST-PLAN.md SW). hosta (primary) + hostb are one gateway behind a fake ISP gateway on
cliw (ispfix.py): the gateway lets exactly one MAC and one DHCP address (100.64.77.10) through and counts everything per source MAC.
The WAN is the macvlan `wan0` with the shared MAC, present only on the active node; the physical NIC `ens18` keeps the runner path
(ha.wan.underlay_address, lab only), so what the rig proves is "the ISP gateway saw one MAC and one address". cli1 is the LAN client
behind the pair; it reaches cliw's test services in the fake ISP's namespace (203.0.113.10) through the pair's NAT.
Ids are `W.SW<n>.*` (blocks in the order of the table: sw0 first; if SW0 fails every later block is skipped, "Proxmox MAC filter").

Measurements come from both sides: the formula's own (`dmzctl ha status`, journal `dmz-ha: pivot`, /run/dmz/ha.garp) and the fixture's
independent ones (DHCP log, gratuitous ARPs per MAC, per-MAC frame counters, a tcpdump on the node's physical NIC for "sent nothing").
A node "dies" (die/revive below): keepalived and the guard stop, wan0 goes, and ens19/ens20 drop everything in and out (nft table
`rigdead`), so the survivor sees silence on the HA link AND on the LAN, as with a power cut; no reboot (that needs the owner's go).
"""
import json
import os
import re
import subprocess
import sys
import threading
import time

import irttblocks as IB
import ispfix
import rigcfg
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
ISP_NS = ispfix.NS
LAN = "192.168.17.1"
RES = "192.168.17.50"
SHARED = rigcfg.SHARED_MAC
IP, GW, TARGET = ispfix.LEASE_IP, ispfix.GW, ispfix.SVC_IP
SECRET = "righa-17"
FIX = f"{L.STATE}/bin/ispfix.py"
FX_EXTRA = []                                    # the namespace lab (lab_suite_w.py) runs the fixture without systemd
GUARD = "dmz-ha-guard"
WAN = "wan0"
SKIP_WHY = "Proxmox MAC filter (check `qm config` firewall=1 / macfilter)"
MANUAL = {"mode": "manual"}
DELAY = 60                                       # takeback delay of the SW6-SW9 config (rigcfg.TAKEBACK)
IRTT_CLIENTS = ["cli1", "cliw"]
IRTT_IP = {"cli1": RES, "cliw": TARGET}          # cli1's reserved lease (SW2.lease) and the service address inside the fake ISP's namespace (the same TARGET as SW2.http)
IRTT_DIR = "/var/tmp/w-irtt"
IRTT_MAX_OUTAGE_MS = 45000                       # failover and takeback: the silence limit of phase F manual
FILTER = f"ether src {SHARED} or net {ispfix.NET} or ip proto 112 or (udp and (port 67 or port 68))"


def other(node):
    return "hostb" if node == "hosta" else "hosta"


# ================================================================== pure helpers (unit tested in tests/test_rig_suite.py)
def facts(doc):
    """What the blocks need from the guard's status JSON (/run/dmz/ha.guard, rewritten every second): keepalived state, syncing, ready, and
    the takeback accounting. An unreadable or missing file is an empty doc: nothing is ready."""
    doc = doc if isinstance(doc, dict) else {}
    return {"state": doc.get("vrrp"), "syncing": bool(doc.get("syncing")), "ready": bool(doc.get("ready")), "phase": doc.get("phase"),
            "holder": doc.get("holder"), "blocked": doc.get("blocked"), "takebacks": doc.get("takebacks", 0), "max": doc.get("max"),
            "hold": doc.get("hold"), "reason": doc.get("reason"), "doc": doc, "text": json.dumps(doc)}


def parse_garp(txt):
    """/run/dmz/ha.garp: a single number, or one line per gratuitous ARP."""
    txt = (txt or "").strip()
    if not txt:
        return 0
    if re.fullmatch(r"\d+", txt):
        return int(txt)
    return len([ln for ln in txt.splitlines() if ln.strip()])


def pivot_info(lines):
    """[(dir, ms to the first DHCP ACK or None, garp)] from `dmz-ha` journal lines: pivot dir=<active|standby> notify= ack= ms= addr= gw= lease= garp=."""
    out = []
    for ln in lines:
        f = dict(re.findall(r"(\w+)=(\S+)", ln))
        out.append((f.get("dir"), int(f["ms"]) if f.get("ms", "-").lstrip("-").isdigit() else None, f.get("garp")))
    return out


def node_tz():
    """The TZ dmzd gives the node's services (R-TIME-17: time.tz, default UTC0), from the rendered systemd drop-in; None: the file is not there
    (a build before 2.1.79), and the runner's local time is the guard's too."""
    try:
        for ln in open("/etc/systemd/system.conf.d/10-tz.conf"):
            m = re.match(r"\s*DefaultEnvironment=TZ=(\S+)", ln)
            if m:
                return m.group(1)
    except OSError:
        pass
    return None


def window_for(now, lead=360, length=1800, tz=None):
    """(start epoch, 'HH:MM-HH:MM' in the guard's time zone): the window opens at a whole minute at least `lead` seconds ahead. The guard reads the
    window in the TZ dmzd gives it (R-TIME-17, UTC0 unless time.tz says otherwise), not in the runner's /etc/localtime (run 1628: SW10 wrote the
    window in Pacific time and the guard, on UTC0, never opened it)."""
    start = int((now + lead) // 60 + 1) * 60
    old = os.environ.get("TZ")
    if tz:
        os.environ["TZ"] = tz
        time.tzset()
    try:
        f = lambda e: time.strftime("%H:%M", time.localtime(e))        # noqa: E731
        return start, f"{f(start)}-{f(start + length)}"
    finally:
        if tz:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()


def garp_of(st, mac=SHARED):
    return (st.get("sniff") or {}).get("garp", {}).get(mac, 0)


def other_garps(st, mac=SHARED):
    return sum(n for m, n in (st.get("sniff") or {}).get("garp", {}).items() if m != mac)


def dhcp_new(st0, st1):
    return (st1.get("dhcp") or [])[len((st0 or {}).get("dhcp") or []):]


def exchanges(entries):
    """(distinct client-started exchanges that ended in an ACK, NAKs) from ispfix log entries: DISCOVER/REQUEST and INIT-REBOOT count, a
    renewal at T1 (unicast, ciaddr set) does not (it happens whenever the lease is half over, not because of a pivot)."""
    return (len({e["xid"] for e in entries if e.get("reply") == "ACK" and e.get("variant") != "renew"}),
            len([e for e in entries if e.get("reply") == "NAK"]))


def guard_config_ok(doc, takeback):
    """The guard's status shows the takeback mode (and window) that was applied."""
    norm = lambda x: re.sub(r"\s", "", str(x or ""))            # noqa: E731
    if (doc or {}).get("mode") != takeback.get("mode"):
        return False
    return takeback.get("mode") != "window" or norm(doc.get("window")) == norm(takeback.get("window"))


GARPS_PER_PIVOT = 6   # R-SW-11 (Q-HA-40): 0, 0.2, 0.5, 1, 2 and 30 s


def garp_ok(now, before, want):
    """The formula's gratuitous-ARP count for a pivot: a running total (delta) or a per-pivot figure (the file itself)."""
    return now - before == want or now == want


def phys_arp(st, node_macs):
    """ARP frames (requests, replies, probes, gratuitous) the fake ISP counted from the nodes' PHYSICAL MACs: the one-MAC proof, must be 0."""
    arp = ((st or {}).get("nft") or {}).get("arp") or {}
    return sum(n for m, n in arp.items() if m in [x.lower() for x in node_macs if x])


LAN_ADDRS = ["192.168.17.2", "192.168.17.3", LAN]          # the nodes' own LAN addresses and the LAN VIP: nobody on the WAN side may answer for them


def arp_who_addrs():
    return [L.ip_of("hosta"), L.ip_of("hostb"), IP] + LAN_ADDRS


def arp_who_problems(res, phys, shared=SHARED):
    """What is wrong with the answers to who-has probes from the WAN side (ispfix arpwho): each node's rig address is answered by that node's
    physical MAC only, the shared WAN address by the shared MAC only, the LAN addresses by nobody. [] = no ARP flux."""
    out = []
    for node, mac in zip(("hosta", "hostb"), phys):
        ip, got = L.ip_of(node), (res or {}).get(L.ip_of(node), [])
        if not mac or got != [mac.lower()]:
            out.append(f"{ip} ({node}'s rig address) answered by {got}, want only its physical MAC {mac}")
    got = (res or {}).get(IP, [])
    if got != [shared.lower()]:
        out.append(f"{IP} (the shared WAN address) answered by {got}, want only {shared}")
    for ip in LAN_ADDRS:
        if (res or {}).get(ip):
            out.append(f"{ip} (LAN side) answered from the WAN side by {res[ip]}, want nobody")
    return out


def rec_arp_who(ctx, label):
    """cliw: ask the wire who-has each address from the fixture's namespace (the real gateway's neighbour table is never touched)."""
    rc, out = fx("arpwho", *arp_who_addrs(), timeout=60)
    try:
        res = json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        res = None
    nm = node_macs(ctx)
    probs = arp_who_problems(res, nm) if res is not None else [f"the probe failed: {out[-200:]}"]
    if probs and res is not None:
        # Where does the who-has die? A capture on the underlay NIC while the probe repeats shows the request leaving and any reply arriving.
        cap = subprocess.Popen(["timeout", "6", "tcpdump", "-nel", "-i", "ens18", "arp"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1)
        fx("arpwho", *arp_who_addrs()[:2], timeout=30)
        print(f"--- {label} arp capture on ens18 while the probe repeats:\n{cap.communicate()[0][-2500:]}", flush=True)
    ctx.t.rec(f"{label}.arp-who", "PASS" if not probs else "FAIL", f"who-has from the fake ISP's side: {res}" + ("" if not probs else f"; PROBLEMS: {probs}"))


def isp_verdict(st, shared, node_macs):
    """The fake ISP's view (ispfix status): frames from MACs other than `shared` in the categories that concern its subnet, frames dropped,
    anything at all from the nodes' physical NICs, and HA signalling (VRRP from anyone; multicast or IPv6 from the shared MAC or a node NIC)."""
    nft = st.get("nft") or {}
    node_macs = [m.lower() for m in node_macs if m]
    others = {}
    for cat in ("dhcp", "arp", "ip", "vrrp"):
        for mac, n in (nft.get(cat) or {}).items():
            if mac != shared.lower() and n:
                others.setdefault(mac, {})[cat] = n
    nic = {}
    for cat in ispfix.CATS:
        for mac, n in (nft.get(cat) or {}).items():
            if mac in node_macs and n:
                nic.setdefault(mac, {})[cat] = n
    sig = sum((nft.get("vrrp") or {}).values())
    for cat in ("mc4", "ip6"):
        for mac, n in (nft.get(cat) or {}).items():
            if mac in node_macs + [shared.lower()]:
                sig += n
    servers = sum(n for m, n in (nft.get("dhcpsrv") or {}).items())
    # INV-7 (runs 1636, 1656): the guard also drops IPv4 multicast and IPv6 of third hosts on the shared Proxmox segment (neither node's NIC,
    # nothing about the subnet); a drop counts against the pair only from a MAC that sent the subnet something or is a node's NIC
    drop = dict(nft.get("drop") or {})
    drops = sum(n for m, n in drop.items() if m in others or m in node_macs)
    return {"others": others, "drops": drops, "drops_all": sum(drop.values()), "drop_by_mac": drop, "node_nics": nic,
            "signalling": sig, "servers": servers}


def cap_frames(text, before=None):
    """tcpdump -tt lines -> [(epoch, line)] (the reading-from-file banner is not a packet)."""
    out = []
    for ln in text.splitlines():
        m = re.match(r"(\d{9,}\.\d+)\s+(.*)", ln)
        if m and (before is None or float(m.group(1)) < before):
            out.append((float(m.group(1)), m.group(2)))
    return out


# ================================================================== cliw: the fixture
def fx(*args, timeout=120):
    return L.sh([sys.executable, FIX] + FX_EXTRA + list(args), timeout=timeout)


def fx_status():
    rc, out = fx("status", timeout=30)
    try:
        return json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        return {"running": False, "nft": None, "error": out[-200:]}


def wait_for(fn, timeout, step=1.0):
    """(value, seconds) of the first truthy fn() within timeout, else (None, timeout)."""
    t0 = time.time()
    while True:
        v = fn()
        if v:
            return v, time.time() - t0
        if time.time() - t0 >= timeout:
            return None, time.time() - t0
        time.sleep(step)


# ================================================================== DUT helpers
def wan_state():
    rc, out = L.sh(f"ip -j -4 addr show dev {WAN}")
    try:
        j = json.loads(out)[0]
    except (ValueError, IndexError):
        return {"exists": False, "ips": [], "mac": None}
    # `ip addr` has no link-layer address in its JSON: read it from sysfs
    return {"exists": True, "mac": L.nic_mac(WAN).lower() or None, "ips": [a["local"] for a in j.get("addr_info", [])]}


def is_holder():
    s = wan_state()
    return s["exists"] and IP in s["ips"]


def wan_exists():
    return os.path.exists(f"/sys/class/net/{WAN}")


def dhcpcd_pids():
    return [p for p in L.sh("pgrep -x dhcpcd")[1].split() if p.isdigit()]


def svc(unit):
    return L.sh(["systemctl", "is-active", unit])[1].strip() == "active"


def guard_doc():
    try:
        with open("/run/dmz/ha.guard") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def ha_facts(d=None):
    return facts(guard_doc())


def leak():
    """Packets of HA signalling that tried to leave on the WAN (nft counter ha_leak, must be 0), or None if unreadable."""
    rc, out = L.sh("nft -j list counter inet dmz ha_leak")
    try:
        return [i["counter"]["packets"] for i in json.loads(out)["nftables"] if "counter" in i][0]
    except (ValueError, KeyError, IndexError):
        return None


def garp_formula():
    return parse_garp(L.sh("cat /run/dmz/ha.garp 2>/dev/null")[1])


def pivot_lines():
    """The pivot lines of wan.sh: since 2.1.73 its `log` writes `dmz-ha: ...` to /run/dmz/keepalived.log, never to the journal (R-HA-56,
    Q-HA-53); the journal is read too, for a node on an older build. Each line carries its own notify= epoch, so the file needs no timestamps."""
    rc, out = L.sh("journalctl -b --no-pager -t dmz-ha -o short-unix; cat /run/dmz/keepalived.log 2>/dev/null")
    return [ln for ln in out.splitlines() if " pivot dir=" in ln]


def pivots_since(t):
    """`dmz-ha pivot` journal lines whose notify= epoch is not older than t: the `active` line is written ~30 s after its pivot, so a line that
    shows up inside a block may belong to the previous one (counting lines before and after would count it as new)."""
    out = []
    for ln in pivot_lines():
        m = re.search(r"notify=(\d+(?:\.\d+)?)", ln)
        if m and float(m.group(1)) >= t - 2:
            out.append(ln)
    return out


def guard_journal_times(since):
    """{'syncing': epoch, 'ready': epoch} of the first guard journal lines `sync: ...` and `ready: ...` after `since`."""
    rc, out = L.sh(f"journalctl -u {GUARD} --no-pager -o short-unix --since @{int(since)}")
    got = {}
    for ln in out.splitlines():
        m = re.match(r"(\d+\.\d+)\s.*?dmz-ha-guard(?:\[\d+\])?: (sync|ready):", ln)
        if m:
            got.setdefault("syncing" if m.group(2) == "sync" else "ready", float(m.group(1)))
    return got


def snap():
    return {"garp": garp_formula(), "t": time.time()}


DEAD = """table inet rigdead {
    chain i {
        type filter hook input priority -500; policy accept;
        iifname { "ens19", "ens20" } drop
    }
    chain o {
        type filter hook output priority -500; policy accept;
        oifname { "ens19", "ens20" } drop
    }
}
"""
CUT = DEAD.replace("rigdead", "rigcut").replace('{ "ens19", "ens20" }', '"ens20"')


def die(ctx=None):
    """A power cut stand-in without a reboot: silent on the LAN and the HA link, services stopped, the shared WAN gone."""
    L.sh(["nft", "-f", "-"], input=DEAD)
    L.sh(f"systemctl stop keepalived.service {GUARD}.service")
    L.sh(f"dhcpcd -x {WAN} 2>/dev/null; pkill -x dhcpcd; ip link del {WAN} 2>/dev/null")


def revive(ctx=None):
    L.sh("nft delete table inet rigdead 2>/dev/null")
    L.sh(f"systemctl start {GUARD}.service; systemctl start keepalived.service")


def cut_link(ctx=None):
    L.sh(["nft", "-f", "-"], input=CUT)


def restore_link(ctx=None):
    L.sh("nft delete table inet rigcut 2>/dev/null")


def heal():
    """Every start of a settle: whatever an earlier block left (a node made dead, a cut link, stopped services) is undone."""
    L.sh("nft delete table inet rigdead 2>/dev/null; nft delete table inet rigcut 2>/dev/null; systemctl start kea-dhcp4 2>/dev/null")
    for u in (GUARD, "keepalived"):
        if not svc(u):
            L.sh(f"systemctl start {u}.service")


def soft_start(ctx):
    ctx.dut.dmzctl(["ha", "failover", "--wait", "20"])


def soft_end(ctx):
    ctx.dut.dmzctl(["ha", "maintenance", "off"])


def takeback_cmd(ctx):
    rc, out = ctx.dut.dmzctl(["ha", "takeback"])
    print(f"dmzctl ha takeback: rc={rc} {out[-300:]}", flush=True)


class Watch:
    """Samples whether wan0 exists every 0.25 s on a thread: how often it appeared and went away, and whether it was there all along."""

    def __init__(self):
        self.p = L.Prober(lambda: "up" if wan_exists() else None, 0.25)

    def start(self):
        self.p.start()
        return self

    def stop(self):
        self.p.stop()
        self.p.join(timeout=5)
        r = [v is not None for _, v in self.p.records]
        self.rises = len([1 for a, b in zip(r, r[1:]) if not a and b])
        self.falls = len([1 for a, b in zip(r, r[1:]) if a and not b])
        self.always = bool(r) and all(r)
        self.never = bool(r) and not any(r)
        return self


class Capture:
    """tcpdump -Q out on the physical NIC for every frame that concerns the ISP (FILTER): the proof that a node "sent nothing"."""

    def __init__(self, name):
        self.path, self.unit = f"{L.STATE}/{name}.pcap", f"rig-w-{name}"

    def start(self):
        L.sh(f"rm -f {self.path}")
        ok, out = L.systemd_run(self.unit, f"tcpdump -nn -U -i ens18 -Q out -w {self.path} '{FILTER}'")
        time.sleep(1)
        return ok

    def stop(self):
        L.stop_unit(self.unit)
        time.sleep(1)
        return cap_frames(L.sh(f"tcpdump -nn -tt -r {self.path} 2>/dev/null")[1])


class Flow(threading.Thread):
    """One TCP connection from cli1 through the pair's NAT to the hold service in the fake ISP's namespace; it must outlive a pivot."""

    def __init__(self, ns, host=TARGET, port=9002):
        super().__init__(daemon=True)
        self.ns, self.host, self.port, self.go, self.sent, self.failed, self.t0 = ns, host, port, True, 0, None, time.time()

    def run(self):
        import socket
        with L.in_ns(self.ns):
            try:
                s = socket.create_connection((self.host, self.port), timeout=10)
                s.settimeout(30)
                s.recv(256)
                while self.go:
                    s.sendall(b"x\n")
                    if not s.recv(16):
                        raise OSError("closed")
                    self.sent += 1
                    time.sleep(1)
                s.close()
            except OSError as ex:
                self.failed = f"{time.time() - self.t0:.0f}s: {ex}"

    def stop(self):
        self.go = False


# ================================================================== the gate (SW0)
def kv_get(ctx, key, timeout, poll=10):
    """A value from the coordinator, waiting up to `timeout` s in short polls. A blip on the client net (run 112: hostb's socket to cliw hung for 405 s
    and killed a whole block with a TimeoutError) costs one poll, not the block. None when it never came."""
    end = time.time() + timeout
    while True:
        left = end - time.time()
        try:
            v = ctx.sy.get(key, timeout=max(1, min(poll, left)))
            if v is not None:
                return v
        except OSError:
            time.sleep(2)
        if time.time() >= end:
            return None


def kv_put(ctx, key, value, tries=8):
    for i in range(tries):
        try:
            ctx.sy.put(key, value)
            return
        except OSError:
            time.sleep(3)
    print(f"kv_put {key}: the coordinator did not answer", flush=True)


def gate(ctx):
    """None to go on, else why every block is skipped (SW0's verdict, or a node that could not be configured)."""
    v = kv_get(ctx, "w.gate", 3) if ctx.sy else None
    return None if v in (None, "ok") else v


def gated(name, fn):
    def run(ctx):
        why = gate(ctx)
        if why:
            ctx.t.skip(f"{name}.skipped", why)
            return
        fn(ctx)
    return run


def fail_gate(ctx, why):
    ctx.broken = True
    if ctx.sy:
        kv_put(ctx, "w.gate", why)


PROBE = {"hostb": ("02:77:5a:0b:00:01", L.SPARES[0]), "cliw": ("02:77:5a:0c:00:01", L.SPARES[1])}


def sw0(ctx):
    """SW0: a macvlan with a guest-chosen MAC on each side (hostb: SPARES[0], cliw: SPARES[1]) answers the other. Proxmox's MAC filter
    would drop a frame whose source is not the NIC's MAC; the fake ISP needs one on cliw, the shared WAN one on both nodes."""
    t, me = ctx.t, ctx.node
    mac, ip = PROBE[me]
    peer = "cliw" if me == "hostb" else "hostb"
    pmac, pip = PROBE[peer]
    old = L.sh("sysctl -n net.ipv4.conf.ens18.arp_ignore")[1].strip() or "0"
    res = {"ok": False, "why": ""}
    verdict = []
    try:
        # the parent NIC must not answer for the macvlan's address with its own MAC (arp_ignore 0 would)
        L.sh("sysctl -qw net.ipv4.conf.ens18.arp_ignore=1")
        L.sh("ip link del swm0 2>/dev/null")
        rc, out = L.sh(f"ip link add swm0 link ens18 address {mac} type macvlan mode private && ip addr add {ip}/24 dev swm0 && ip link set swm0 up")
        kv_put(ctx, f"w.sw0.{me}", {"ok": rc == 0, "err": out})
        theirs = kv_get(ctx, f"w.sw0.{peer}", 90)
        ok = False
        if rc == 0 and theirs and theirs.get("ok"):
            L.sh(f"ip neigh flush {pip}")
            rc, out = L.sh(f"arping -c 3 -w 6 -I {'swm0' if me == 'hostb' else 'ens18'} {pip}", timeout=30)
            got = sorted(set(m.lower() for m in re.findall(r"\[([0-9A-Fa-f:]{17})\]", out)))
            ok = pmac in got
            res["why"] = f"arping {pip} (the peer's macvlan): replies from {got} (want {pmac}; any other MAC is the parent NIC answering too)"
        else:
            res["why"] = f"the macvlan could not be set up here ({out}) or on {peer} ({theirs})"
        res["ok"] = ok
        t.rec(f"SW0.mac-{me}", "PASS" if ok else "FAIL", f"{me} with MAC {mac} on ens18: {res['why']}")
        kv_put(ctx, f"w.sw0.{me}.res", res)
        other_res = kv_get(ctx, f"w.sw0.{peer}.res", 90)               # the peer must be done pinging before the macvlan goes
        if me == "cliw":
            good = ok and bool(other_res and other_res.get("ok"))
            verdict.append(good)
            kv_put(ctx, "w.gate", "ok" if good else SKIP_WHY)
            if not good:
                t.rec("SW0.gate", "FAIL", SKIP_WHY + ": every later block of the phase is skipped")
    finally:
        L.sh("ip link del swm0 2>/dev/null")
        L.sh(f"sysctl -qw net.ipv4.conf.ens18.arp_ignore={old}")
        if me == "cliw" and not verdict:                     # an exception on the way: the phase must not go on as if SW0 had passed
            kv_put(ctx, "w.gate", SKIP_WHY)


def w_fixture(ctx):
    t = ctx.t
    rc, out = fx("setup", "--mode", "fixed", "--mac", SHARED, "--nic", "ens18")
    t.rec("SW1.fixture", "PASS" if rc == 0 else "FAIL", out[-200:])
    ok = rc == 0
    if ok:
        rc, out = fx("selftest")
        try:
            j = json.loads(out.splitlines()[-1])
        except (ValueError, IndexError):
            j = {"ok": False, "detail": out[-200:]}
        ok = j["ok"]
        t.rec("SW1.fixture-selftest", "PASS" if ok else "FAIL", f"a temporary client with the allowed MAC takes the lease: {j['detail']}")
        j = L.http_json(TARGET, 8081, ns=ISP_NS)
        t.rec("SW1.fixture-services", "PASS" if (j or {}).get("service") == "isp" else "FAIL", f"test services on {TARGET} in the fake ISP: {j}")
    if not ok and ctx.sy:
        kv_put(ctx, "w.gate", "the fake ISP gateway fixture did not come up")


# ================================================================== SW1: apply
def apply_tb(ctx, tid, takeback):
    cfg = ctx.data["base"] = rigcfg.ha_shared(ctx.node, ctx.data["macs"], takeback=takeback)
    rc, _ = ctx.dut.apply(cfg, tid)
    if rc:
        fail_gate(ctx, f"the apply failed on {ctx.node}")
        return False
    # the guard must have taken the new takeback settings (run 112: it kept the old mode after a re-apply and SW10's window never opened)
    ok, secs = wait_for(lambda: guard_config_ok(ha_facts()["doc"], takeback), 25, 1)
    doc = ha_facts()["doc"]
    ctx.t.rec(f"{tid}.guard-config", "PASS" if ok else "FAIL",
              f"the guard runs mode={doc.get('mode')!r} window={doc.get('window')!r} delay={doc.get('delay')!r} (applied: {takeback}); "
              f"{'matched after %.0f s' % secs if ok else 'STALE after 25 s'}")
    return True


def d_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        fail_gate(ctx, f"dut.prepare failed on {ctx.node}")
        return
    os.makedirs("/etc/dmz", exist_ok=True)
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)  # R-SEC-41
    with open("/etc/dmz/ha/vrrp.secret", "w") as fh:
        fh.write(SECRET + "\n")
    os.chmod("/etc/dmz/ha/vrrp.secret", 0o600)
    os.makedirs(os.path.dirname(rigcfg.SYNC_KEY_FILE), mode=0o700, exist_ok=True)  # R-SEC-41
    with open(rigcfg.SYNC_KEY_FILE, "w") as fh:                  # the guard's sync channel key (ha.sync_key_file), the same on both nodes
        fh.write(rigcfg.SYNC_KEY + "\n")
    os.chmod(rigcfg.SYNC_KEY_FILE, 0o600)
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    kv_put(ctx, f"w.mac.{ctx.node}", macs["ens18"])
    if not apply_tb(ctx, "apply", MANUAL):
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("SW1.C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'} {re.findall(r'^(?:installed|removed) (\S+)', out, re.M)[:6]}")


def w_prep(ctx):
    ctx.t.run("svc.isp", lambda: (L.http_json(TARGET, 8081, ns=ISP_NS) is not None, f"the test services answer on {TARGET}"))
    fx("reset-counters")


def d_sw1(ctx):
    """SW1: the primary holds wan0 (shared MAC, 100.64.77.10, default route via the ISP gateway), the secondary has no wan0 and no dhcpcd."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me == "hosta":
        ok, secs = wait_for(is_holder, 240, 2)
        t.rec("SW1.active", "PASS" if ok else "FAIL", f"hosta holds {WAN} with {IP} after {secs:.0f}s: {wan_state()}")
        s = wan_state()
        t.rec("SW1.mac", "PASS" if s["mac"] == SHARED else "FAIL", f"{WAN} has the shared MAC {s['mac']} (want {SHARED}, ens18 keeps {L.nic_mac('ens18')})")
        rt = L.sh(f"ip route get {TARGET}")[1]
        t.rec("SW1.route", "PASS" if f"dev {WAN}" in rt and f"via {GW}" in rt else "FAIL", f"route to the internet: {rt.splitlines()[0] if rt else ''}")
        # the formula's dhcpcd hook records the lease in shell form (`dhcpcd -U` printed nothing on the rig: run 101)
        srv = L.sh("sed -n 's/^LEASE_SERVER=//p' /var/lib/dmz/wan-lease.env")[1].strip()
        t.rec("SW1.lease-server", "PASS" if srv == GW else "FAIL", f"the lease came from {GW} (LEASE_SERVER in wan-lease.env): {srv!r}")
        pids = L.sh("pgrep -af dhcpcd")[1]
        t.rec("SW1.dhcpcd", "PASS" if pids and "ens18" not in pids and "ens19" not in pids else "FAIL", f"dhcpcd runs for {WAN} only: {pids[:200]!r}")
        # the guard rewrites its status once a second and the pivot to active runs from the MASTER notify: allow the file to catch up (run 138)
        wait_for(lambda: ha_facts(d)["state"] == "MASTER", 20, 1)
        f = ha_facts(d)
        t.rec("SW1.state", "PASS" if f["state"] == "MASTER" else "FAIL", f"keepalived state {f['state']} (want MASTER); status: {f['text'][-300:]!r}")
    else:
        ok, secs = wait_for(lambda: ha_facts(d)["state"] == "BACKUP", 180, 3)
        f = ha_facts(d)
        t.rec("SW1.standby-state", "PASS" if ok else "FAIL", f"hostb is {f['state']} after {secs:.0f}s (want BACKUP); ready={f['ready']}; {f['text'][-300:]!r}")
        t.rec("SW1.standby-no-wan", "PASS" if not wan_exists() and not dhcpcd_pids() else "FAIL", f"hostb has no {WAN} and no dhcpcd (wan={wan_state()}, dhcpcd={dhcpcd_pids()})")
    rec_arp_sysctls(t, "SW1.arp-sysctls", me)
    txt = d.dmzctl(["ha", "status"])[1]
    t.rec("SW1.status-text", "PASS" if re.search(r"guard", txt, re.I) and "HA signalling on the WAN" in txt else "FAIL", f"dmzctl ha status shows the shared-WAN block: {txt[-300:]!r}")
    t.rec("SW1.guard", "PASS" if svc(GUARD) and svc("keepalived") else "FAIL", f"{GUARD} and keepalived active on {me}")
    v6 = L.sh("sysctl -n net.ipv6.conf.ens18.disable_ipv6")[1].strip()
    t.rec("SW1.underlay", "PASS" if v6 == "1" and L.ip_of(me) in L.sh("ip -4 -o addr show dev ens18")[1] else "FAIL",
          f"ens18 has the rig address {L.ip_of(me)} and IPv6 off (disable_ipv6={v6})")
    t.rec("SW1.ci", "PASS" if L.reach_forgejo()[0] else "FAIL", "the node still reaches CI")


def w_sw1(ctx):
    t = ctx.t

    def acked():
        st = fx_status()
        n, nak = exchanges(st.get("dhcp") or [])
        return st if n else None

    st, secs = wait_for(acked, 240, 3)
    if not st:
        st = fx_status()
    n, nak = exchanges(st.get("dhcp") or [])
    macs = {e["mac"] for e in st.get("dhcp") or []}
    t.rec("SW1.isp-lease", "PASS" if n >= 1 and nak == 0 and macs == {SHARED} else "FAIL",
          f"the fake ISP gave {IP} after {secs:.0f}s: {n} exchange(s), {nak} NAK, client MACs {sorted(macs)} (want [{SHARED}])")
    ok, _ = wait_for(lambda: L.ping_stats(IP, 3, ns=ISP_NS)[1] == 3, 60, 3)
    ent = L.sh(f"ip -n {ISP_NS} neigh show {IP}")[1]
    t.rec("SW1.isp-sees", "PASS" if ok and SHARED in ent.lower() else "FAIL", f"the gateway reaches {IP}; neighbour entry: {ent!r}")


# ================================================================== SW2: the client behind the pair
def c_clients(ctx):
    t = ctx.t
    c = ctx.cli = L.Client(ctx.node, t)
    t.run("client.ns", c.setup_ns)
    lease, secs = L.lease_retry("ens19", rigcfg.RESERVED_MAC, hostname=rigcfg.CLIENT_NAME, ns=NS, total=240)
    c.lease = lease
    c.configure(lease)
    t.rec("SW2.lease", "PASS" if lease.ip == RES and lease.router == [LAN] else "FAIL",
          f"cli1 got {lease.ip} (want {RES}) with router {lease.router} (the LAN VIP {LAN}) after {secs:.0f}s")
    t.run("SW2.vip", lambda: (L.ping_stats(LAN, 3, ns=NS)[1] == 3, f"the LAN VIP {LAN} answers"))


def c_sw2(ctx):
    t = ctx.t
    st, fl, ans, rc, raw = L.dig(LAN, "example.com", ns=NS)
    t.rec("SW2.dns", "PASS" if st == "NOERROR" and ans else "FAIL", f"example.com via the LAN VIP -> {st} {[a[-1] for a in ans][:3]}")
    j = L.http_json(TARGET, 8081, ns=NS)
    t.rec("SW2.http", "PASS" if (j or {}).get("service") == "isp" and j.get("client") == IP else "FAIL",
          f"http to {TARGET}:8081 through the pair's NAT: {j} (the service must see {IP})")
    b = L.tcp_banner(TARGET, 9000, ns=NS)
    t.rec("SW2.tcp", "PASS" if b and b.endswith(IP) else "FAIL", f"tcp banner {b!r} (must name {IP})")
    r = L.udp_echo(TARGET, 9001, ns=NS)
    t.rec("SW2.udp", "PASS" if r and r.startswith(f"isp {IP} ") else "FAIL", f"udp echo {r!r}")
    t.rec("SW2.ping", "PASS" if L.ping_stats(TARGET, 3, ns=NS)[1] == 3 else "FAIL", f"ping {TARGET} through the pair")


def w_sw2(ctx):
    t = ctx.t
    n = L.ping_stats(IP, 3, ns=ISP_NS)[1]
    ent = L.sh(f"ip -n {ISP_NS} neigh show {IP}")[1]
    t.rec("SW2.cliw-sees", "PASS" if n == 3 and SHARED in ent.lower() else "FAIL",
          f"the fake ISP's side reaches the pair's one address {IP} ({n}/3), MAC {ent!r}; the service saw the client as {IP} (SW2.http)")


# ================================================================== SW3: what the ISP saw
def w_sw3(ctx):
    t = ctx.t
    nodes = [kv_get(ctx, f"w.mac.{n}", 10) for n in ("hosta", "hostb")]
    st = fx_status()
    v = isp_verdict(st, SHARED, nodes)
    t.rec("SW3.one-mac", "PASS" if not v["others"] and v["drops"] == 0 else "FAIL",
          f"frames that concern the ISP subnet from MACs other than {SHARED}: {v['others'] or 0}; frames the gateway dropped: {v['drops']}")
    t.rec("SW3.nodes-silent", "PASS" if not v["node_nics"] and all(nodes) else "FAIL",
          f"the nodes' physical NICs {nodes} sent nothing to the ISP side (DHCP, ARP, IP, VRRP, multicast, IPv6): {v['node_nics'] or 0}")
    rec_arp_who(ctx, "SW3")
    pa = phys_arp(st, nodes)
    t.rec("SW3.physical-arp", "PASS" if pa == 0 and all(nodes) else "FAIL",
          f"ARP frames from the nodes' physical MACs {nodes} that concern the ISP subnet: {pa} (want 0: the ISP gateway saw one MAC)")
    t.rec("SW3.no-signalling", "PASS" if v["signalling"] == 0 else "FAIL", f"VRRP, multicast or IPv6 frames from the pair: {v['signalling']}")
    n, nak = exchanges(st.get("dhcp") or [])
    t.rec("SW3.other-dhcp-servers", "PASS", f"info: other DHCP servers on the wire answered {v['servers']} time(s) (the rig's own client-net server answers the pair's broadcasts; "
          f"the ISP's server is the only one wan.dhcp_servers accepts)")
    t.rec("SW3.dhcp", "PASS" if n >= 1 and nak == 0 and st.get("locked") == SHARED else "FAIL",
          f"DHCP exchanges {n}, NAKs {nak}, allowed MAC {st.get('locked')}; log {[(e['msg'], e.get('variant'), e['reply']) for e in st.get('dhcp') or []][:8]}")


def node_macs(ctx):
    return [kv_get(ctx, f"w.mac.{n}", 5) for n in ("hosta", "hostb")]


def arp_sysctls():
    """{dev: (arp_ignore, arp_announce)} of the underlay and, where it exists, wan0: the formula sets 1 and 2 (no ARP flux between the NICs)."""
    out = {}
    for dev in ("ens18", WAN):
        if os.path.exists(f"/sys/class/net/{dev}"):
            vals = []
            for k in ("ignore", "announce"):
                v = L.sh(f"sysctl -n net.ipv4.conf.{dev}.arp_{k}")[1].strip()
                vals.append(int(v) if v.lstrip("-").isdigit() else -1)
            out[dev] = tuple(vals)
    return out


def rec_arp_sysctls(t, tid, me):
    a = arp_sysctls()
    t.rec(tid, "PASS" if a and all(v == (1, 2) for v in a.values()) else "FAIL",
          f"{me}: (arp_ignore, arp_announce) {a} (want (1, 2) on the underlay and on {WAN} where it exists: no ARP flux between the two NICs)")


def counter_packets(name):
    rc, out = L.sh(f"nft -j list counter inet dmz {name}")
    try:
        return [i["counter"]["packets"] for i in json.loads(out)["nftables"] if "counter" in i][0]
    except (ValueError, KeyError, IndexError):
        return None


def d_sw3(ctx):
    rec_arp_sysctls(ctx.t, "SW3.arp-sysctls", ctx.node)
    ctx.t.rec("SW3.wan-mcast", "PASS", f"info: {ctx.node}: multicast the box tried to send on the WAN and the underlay and the firewall stopped (nft counter wan_mcast): {counter_packets('wan_mcast')}")
    lk = leak()
    ctx.t.rec("SW3.leak", "PASS" if lk == 0 else "FAIL", f"{ctx.node}: HA signalling that tried to leave on the WAN (nft counter ha_leak): {lk} (want 0)")


# ================================================================== a pivot with everybody watching (SW4, SW5, SW12)
def egress():
    return (L.http_json(TARGET, 8081, timeout=1, ns=NS) or {}).get("client") or None


def isp_ping():
    return "ok" if L.ping_stats(IP, 1, wait=1, ns=ISP_NS)[1] == 1 else None


def move(ctx, label, new, acts, limit, act_at=8, chk_at=58, dur=62, pivots=1):
    """One WAN pivot. `acts` is {node: [(seconds after the start, fn)]}; `new` is the node that must end up holding the WAN. DUTs: the pivot and
    the formula's measurements; cli1: its egress address and outage; cliw: the ISP's view (outage, gratuitous ARPs, DHCP, frames)."""
    t, me = ctx.t, ctx.node
    t0 = time.time()
    pr, st0, before, fine = None, None, None, None
    if me == "cli1":
        pr = L.Prober(egress, 0.2, ns=NS)
        fine = L.FineProbe(TARGET, 9001, 0.02, ns=NS)     # the outage to 20 ms: the HTTP probe's timeout is 1 s (1.0 s means "at most about a second")
    elif me == "cliw":
        pr, st0 = L.Prober(isp_ping, 0.25), fx_status()
    else:
        before = snap()
        # a lost release of the block's barrier (a conntrack flush on the standby: run 288, SW8.die on hostb) lets this node pass up to ~35 s after
        # its partners, whose trigger has then already fired: its pivots are counted from when it began to wait
        before["t"] = min(before["t"], getattr(ctx.sy, "barrier_began", before["t"]))
    if pr:
        pr.start()
    if fine:
        fine.start()
    todo = sorted(acts.get(me, []), key=lambda a: a[0])
    seen = None
    while time.time() - t0 < chk_at:
        off = time.time() - t0
        if todo and off >= todo[0][0]:
            todo.pop(0)[1](ctx)
            continue
        if me == new and seen is None and is_holder():
            seen = off
        time.sleep(0.25)
    if pr:
        pr.stop()
        pr.join(timeout=5)
        outs = pr.outages()
        worst = max((ln for _, ln in outs), default=0.0)
        t.rec(f"{label}.outage", "PASS" if worst < limit and len(pr.records) > 100 else "FAIL",
              f"{'cli1 through the pair' if me == 'cli1' else 'the ISP gateway pinging ' + IP}: {len(pr.records)} probes, longest outage {worst:.1f}s "
              f"(want < {limit:.0f} s), gaps {[(round(s), round(ln, 1)) for s, ln in outs]}")
    if fine:
        fine.stop()
        fine.join(timeout=5)
        t.rec(f"{label}.outage-fine", "PASS", f"cli1 to the ISP's test services, fine probe: {L.fine_summary(fine.replies, fine.sent, fine.interval)} (information, never a verdict)")
    if me == "cli1":
        seen_ips = sorted(set(pr.values()))
        t.rec(f"{label}.source", "PASS" if seen_ips == [IP] else "FAIL", f"cliw's service saw cli1 as {seen_ips} throughout (want [{IP}])")
    elif me == "cliw":
        st1 = fx_status()
        g, go = garp_of(st1) - garp_of(st0), other_garps(st1) - other_garps(st0)
        t.rec(f"{label}.garp-isp", "PASS" if g == GARPS_PER_PIVOT * pivots and go == 0 else "FAIL",
              f"gratuitous ARPs the ISP saw from {SHARED}: {g} (want exactly {6 * pivots}: 6 per pivot, R-SW-11), from other MACs: {go}")
        new_d = dhcp_new(st0, st1)
        n, nak = exchanges(new_d)
        t.rec(f"{label}.dhcp", "PASS" if n >= 1 and nak == 0 else "FAIL",
              f"DHCP during the pivot: {n} ACKed exchange(s), {nak} NAK(s): {[(e['msg'], e.get('variant'), e['reply']) for e in new_d][:6]}")
        v0, v1 = isp_verdict(st0, SHARED, []), isp_verdict(st1, SHARED, [])
        t.rec(f"{label}.one-mac", "PASS" if v1["others"] == v0["others"] and v1["drops"] == v0["drops"] else "FAIL",
              f"other MACs seen: {v1['others'] or 0}, frames dropped {v1['drops']} (was {v0['drops']}), dropped by MAC now {v1['drop_by_mac']}, before {v0['drop_by_mac']}")
        nm = node_macs(ctx)
        pa = phys_arp(st1, nm) - phys_arp(st0, nm)
        t.rec(f"{label}.physical-arp", "PASS" if pa == 0 and all(nm) else "FAIL", f"ARP frames from the nodes' physical MACs during the pivot: {pa} (want 0)")
        rec_arp_who(ctx, label)
        n = L.ping_stats(IP, 3, ns=ISP_NS)[1]
        ent = L.sh(f"ip -n {ISP_NS} neigh show {IP}")[1]
        t.rec(f"{label}.same-address", "PASS" if n == 3 and SHARED in ent.lower() else "FAIL", f"{IP} answers ({n}/3) from {ent!r}")
    else:
        dut_checks(ctx, label, new, before, seen, act_at, pivots)
    time.sleep(max(0, dur - (time.time() - t0)))


def dut_checks(ctx, label, new, before, seen, act_at, pivots):
    t, d, me = ctx.t, ctx.dut, ctx.node
    f = ha_facts(d)
    if me == new:
        s = wan_state()
        ok = seen is not None and s["exists"] and s["mac"] == SHARED and IP in s["ips"]
        t.rec(f"{label}.holder", "PASS" if ok else "FAIL",
              f"{me} holds {WAN} with {s['mac']} {s['ips']} (want {SHARED} and the same address {IP}); it appeared "
              f"{'%.1f s after the trigger' % (seen - act_at) if seen is not None else 'never'}")
        rt = L.sh(f"ip route get {TARGET}")[1]
        t.rec(f"{label}.route", "PASS" if f"dev {WAN}" in rt and f"via {GW}" in rt else "FAIL", f"route to the internet: {rt.splitlines()[0] if rt else ''}")
        g = garp_formula()
        t.rec(f"{label}.garp", "PASS" if garp_ok(g, before["garp"], GARPS_PER_PIVOT * pivots) else "FAIL",
              f"gratuitous ARPs in /run/dmz/ha.garp: {g} (was {before['garp']} before the trigger; want {GARPS_PER_PIVOT * pivots} for this pivot)")
        lines = pivots_since(before["t"])
        info = pivot_info(lines)
        t.rec(f"{label}.pivot", "PASS" if any(i[0] == "active" for i in info) else "FAIL",
              f"journal lines `dmz-ha pivot dir=`: {len(lines)}; (dir, ms to the first ACK, garp) {info}; {lines[-1][-200:] if lines else ''}")
        rec_arp_sysctls(t, f"{label}.arp-sysctls", me)
        lk = leak()
        t.rec(f"{label}.leak", "PASS" if lk == 0 else "FAIL", f"{me}: HA signalling that tried to leave on the WAN (nft counter ha_leak): {lk} (want 0)")
        t.rec(f"{label}.state", "PASS" if f["state"] == "MASTER" else "FAIL", f"keepalived state {f['state']} (want MASTER)")
    else:
        t.rec(f"{label}.released", "PASS" if not wan_exists() and not dhcpcd_pids() else "FAIL",
              f"{me} has no {WAN} and no dhcpcd (wan={wan_state()}, dhcpcd={dhcpcd_pids()}); keepalived state {f['state']}")
    print(f"--- ha status on {me}:\n{d.dmzctl(['ha', 'status'])[1]}", flush=True)


def w_irtt_server(ctx):
    """cliw: irtt server in the fake ISP's namespace, at TARGET: UDP 2112 from the pair's NATed LAN client passes the ISP fixture like the SW2.udp echo does (it only filters the MACs and the DHCP address)."""
    IB.ns_server(ctx, "irtt.server.cliw", ns=ISP_NS)


def stats_flow(name, label, irtt_event=None):
    """The TCP session across a round (SW4 soft, SW5 hard) and, with `irtt_event`, a voice stream from cli1 to the fake ISP's service for the same window: it starts
    with the session and ends (SIGINT) and is judged after the round's takeback, ids `W.irtt.<event>.voice.cli1-cliw`; the outage in ms is the finding."""
    def start(ctx):
        for attempt in range(2):        # run 100 (L): the first connect right after the L4/L5 cuts timed out once; one more try, the verdict is the last
            th = Flow(NS)
            th.start()
            ctx.threads.append(th)
            ctx.data[name] = th
            for _ in range(16):         # the first echo can wait on a SYN retransmit (phase L run 96: none in 4 s); fail only after 16 s
                time.sleep(1)
                if th.sent > 1 or th.failed:
                    break
            if th.sent > 1 and not th.failed:
                break
            th.stop()
        ctx.t.rec(f"{label}.flow-start", "PASS" if th.is_alive() and not th.failed and th.sent > 1 else "FAIL",
                  f"a TCP session to {TARGET}:9002 through the pair's NAT: {th.sent} echoes {th.failed or ''}")
        if irtt_event:
            IB.window_start(ctx, name + ".irtt", f"irtt.{irtt_event}.voice", IRTT_CLIENTS, IRTT_IP, f"{IRTT_DIR}/{irtt_event}", ns=NS)

    def check(ctx):
        if irtt_event:
            IB.window_end(ctx, name + ".irtt", f"irtt.{irtt_event}.voice", IRTT_CLIENTS, IRTT_IP, f"{IRTT_DIR}/{irtt_event}", "voice",
                          {"max_outage_ms": IRTT_MAX_OUTAGE_MS}, tag=f"W.irtt.{irtt_event}.voice")
        th = ctx.data.get(name)
        if not th:
            return
        ctx.t.rec(f"{label}.session", "PASS" if th.is_alive() and not th.failed else "FAIL",
                  f"the TCP session through the NAT survived the pivots: {'alive, %d echoes' % th.sent if not th.failed else th.failed}")
        th.stop()
    return start, check


def ready_wait(node, timeout=150):
    def fn(ctx):
        if ctx.node != node:
            return
        ok, secs = wait_for(lambda: ha_facts(ctx.dut)["ready"], timeout, 3)
        ctx.t.rec(f"ready.{node}", "PASS" if ok else "FAIL", f"{node} is a ready standby after {secs:.0f}s")
    return fn


def soft_round(label, limit=20.0):
    def fn(ctx):
        move(ctx, label, "hostb", {"hosta": [(8, soft_start), (26, soft_end)]}, limit)
    return fn


def back_round(label, limit=20.0):
    def fn(ctx):
        move(ctx, label, "hosta", {"hosta": [(8, takeback_cmd)]}, limit)
    return fn


def hard_round(label, limit=30.0):
    def fn(ctx):
        move(ctx, label, "hostb", {"hosta": [(8, die), (32, revive)]}, limit)
    return fn


# ================================================================== settle: back to "hosta holds the WAN, hostb is a ready standby"
def last_pivot_notify():
    """Epoch of the last pivot's notify on this node (/run/dmz/ha.pivot, written when the pivot starts), or 0."""
    m = re.search(r"^notify=(\d+(?:\.\d+)?)", L.sh("cat /run/dmz/ha.pivot 2>/dev/null")[1], re.M)
    return float(m.group(1)) if m else 0.0


def pivot_quiet(label):
    """Wait until 36 s after this node's last pivot: its 30 s gratuitous ARP must not land in the next scenario's count (run 1889, SW4.soft.garp-isp
    7 for 6: SW4 began 3 s after SW3, within 30 s of the bring-up's pivot). settle() waits the same way; SW4 is the first scenario after the bring-up."""
    def fn(ctx):
        quiet = max(0.0, last_pivot_notify() + 36 - time.time())
        if quiet:
            time.sleep(quiet)
        ctx.t.rec(f"{label}.quiet", "PASS", f"{ctx.node}: waited {quiet:.0f}s for the last pivot's gratuitous ARPs to end")
    return fn


def settle(label, want="hosta", manual=True, timeout=300):
    def fn(ctx):
        t, d, me = ctx.t, ctx.dut, ctx.node
        heal()
        # R-HA-30: the role-change limiter is per node and persistent; the scenarios flip roles faster than its default (4 in 600 s), and a tripped one stops the automatic takeback
        rc, out = d.dmzctl(["ha", "rate-reset"])
        print(f"{label}: dmzctl ha rate-reset: rc={rc} {out[-120:]}", flush=True)
        if me == "hosta":
            rc, out = d.dmzctl(["ha", "takeback", "--reset"])      # the flap state carries over between scenarios (it is persistent): counters only
            print(f"{label}: dmzctl ha takeback --reset: rc={rc} {out[-160:]}", flush=True)
        t0, issued = time.time(), False
        ok = False
        while time.time() - t0 < timeout:
            f = ha_facts(d)
            if me == want:
                if is_holder() and f["state"] == "MASTER" and not f["hold"]:
                    ok = True
                    break
                if not issued and f["ready"] and not is_holder() and (manual and time.time() - t0 > 20 or time.time() - t0 > 200):
                    takeback_cmd(ctx)
                    issued = True
            elif not is_holder() and f["ready"] and f["state"] == "BACKUP":
                ok = True
                break
            time.sleep(3)
        quiet = max(0.0, last_pivot_notify() + 36 - time.time())
        if ok and quiet:
            time.sleep(quiet)         # the 30 s gratuitous ARP of that pivot must not land in the next scenario's counting (run 112, SW11.garp-isp)
        f = ha_facts(d)
        t.rec(f"{label}.settled", "PASS" if ok else "FAIL",
              f"{me}: {'holds' if is_holder() else 'does not hold'} {WAN}, state {f['state']}, ready={f['ready']} after {time.time() - t0:.0f}s"
              f"{' (takeback issued)' if issued else ''}")
        if not ok:
            print(f"--- ha status on {me}:\n{f['text']}", flush=True)
    return fn


def step_tag(prefix, k):
    return f"{prefix}.{k}"


def quiesce(ctx, tag, want="hosta", timeout=150):
    """R4: a step that changed the holder is complete before the next action. Each DUT waits until its own side is settled (the new holder has
    wan0 and the address, the other node is a ready BACKUP with no wan0), then both meet on the coordinator, then 3 s more."""
    me, t0 = ctx.node, time.time()

    def mine():
        f = ha_facts()
        if me == want:
            return is_holder() and f["state"] == "MASTER" and not f["hold"]
        return not wan_exists() and f["ready"] and f["state"] == "BACKUP"

    timeout = min(timeout, 180)                  # run 112: a 900 s wait here held the barriers of the next scenarios until they timed out
    ok, secs = wait_for(mine, timeout, 1)
    kv_put(ctx, f"w.q.{tag}.{me}", bool(ok))
    peer = kv_get(ctx, f"w.q.{tag}.{other(me)}", timeout)
    good = bool(ok and peer)
    ctx.t.rec(f"quiesce.{tag}", "PASS" if good else "FAIL",
              f"{me}: settled after {secs:.0f}s ({'holds' if is_holder() else 'does not hold'} {WAN}); peer settled: {peer}")
    if not good:                                  # do not cascade: put the pair back into a known state before the scenario goes on
        settle(f"quiesce.{tag}.recover", want=want, manual=True, timeout=150)(ctx)
    time.sleep(3)


def reapply(label, takeback):
    """A re-apply must not move the WAN (a guard restart on the active node resumes as the holder; a keepalived.conf change reloads): recorded."""
    def fn(ctx):
        was, t_start = is_holder(), time.time()
        if apply_tb(ctx, label, takeback):
            time.sleep(5)
            now, lines = is_holder(), pivots_since(t_start)
            ctx.t.rec(f"{label}.holder-unchanged", "PASS" if now == was and not lines else "FAIL",
                      f"{ctx.node} {'held' if was else 'did not hold'} {WAN} before the re-apply and {'holds' if now else 'does not hold'} it after; "
                      f"new pivot lines: {len(lines)} {lines[-1][-160:] if lines else ''}")
    return fn


# ================================================================== long scenarios: one actor, the others watch until it says done
def observer_start(ctx):
    """cli1: probes cliw's service through the pair; cliw: the ISP gateway pings the pair's address and takes a fixture snapshot."""
    if ctx.node == "cli1":
        pr = L.Prober(egress, 0.2, ns=NS)
    elif ctx.node == "cliw":
        pr = L.Prober(isp_ping, 0.25)
        ctx.data["st0"] = fx_status()
    else:
        return None
    pr.start()
    return pr


def observer_end(ctx, label, pr, limit, pivots=None):
    t = ctx.t
    if pr is None:
        return
    pr.stop()
    pr.join(timeout=5)
    outs = pr.outages()
    worst = max((ln for _, ln in outs), default=0.0)
    t.rec(f"{label}.outage", "PASS" if worst < limit and len(pr.records) > 100 else "FAIL",
          f"{'cli1 through the pair' if ctx.node == 'cli1' else 'the ISP gateway pinging ' + IP}: {len(pr.records)} probes, longest outage {worst:.1f}s "
          f"(want < {limit:.0f} s), gaps {[(round(s), round(ln, 1)) for s, ln in outs]}")
    if ctx.node == "cli1":
        seen = sorted(set(pr.values()))
        t.rec(f"{label}.source", "PASS" if seen == [IP] else "FAIL", f"cliw's service saw cli1 as {seen} throughout (want [{IP}])")
    elif pivots is not None:
        st0, st1 = ctx.data["st0"], fx_status()
        g = garp_of(st1) - garp_of(st0)
        t.rec(f"{label}.garp-isp", "PASS" if g == 6 * pivots and other_garps(st1) - other_garps(st0) == 0 else "FAIL",
              f"gratuitous ARPs the ISP saw from {SHARED}: {g} (want exactly {6 * pivots}: 6 per pivot, R-SW-11), from other MACs: {other_garps(st1) - other_garps(st0)}")
        nm = node_macs(ctx)
        pa = phys_arp(st1, nm) - phys_arp(st0, nm)
        t.rec(f"{label}.physical-arp", "PASS" if pa == 0 and all(nm) else "FAIL", f"ARP frames from the nodes' physical MACs: {pa} (want 0)")
        n, nak = exchanges(dhcp_new(st0, st1))
        v, v0 = isp_verdict(st1, SHARED, []), isp_verdict(st0, SHARED, [])
        t.rec(f"{label}.isp", "PASS" if n == pivots and nak == 0 and v["others"] == v0["others"] and v["drops"] == v0["drops"] else "FAIL",
              f"the ISP saw {n} DHCP exchange(s) that a client started (want {pivots}), {nak} NAK, new other MACs {v['others'] != v0['others']}, "
              f"dropped {v['drops'] - v0['drops']}")


def signals(*keys):
    """An actor always tells the watchers it is done, also when it dies of an exception (they would wait for their whole timeout)."""
    def deco(fn):
        def run(ctx):
            try:
                return fn(ctx)
            finally:
                for k in keys:
                    kv_put(ctx, k, {"done": True})
        run.__name__, run.__wrapped__ = fn.__name__, fn
        return run
    return deco


def idle_until(ctx, key, timeout):
    return kv_get(ctx, key, timeout)


# ------------------------------------------------------------------ SW6 (R1): the primary dies, comes back, takes back after the delay
def die_round(label):
    def fn(ctx):
        move(ctx, label, "hostb", {"hosta": [(8, die)]}, 30.0)
    return fn


@signals("w.sw6.done")
def sw6_hosta(ctx):
    """hosta starts again while hostb holds the WAN: held, syncing, ready, then ONE takeback after `delay`, and nothing sent before that."""
    t, d = ctx.t, ctx.dut
    before, w = snap(), Watch().start()
    cap = Capture("sw6")
    cap.start()
    t0 = time.time()
    revive()
    seen, taken = {}, None
    limit = 60 + DELAY + 150
    while time.time() - t0 < limit:
        if wan_exists():
            taken = time.time()
            break
        f = ha_facts(d)
        for k in ("syncing", "ready"):
            if f[k] and k not in seen:
                seen[k] = time.time() - t0
        time.sleep(0.2)                                      # the sync can be over in 1-5 s: poll fast
    for k, v in guard_journal_times(t0).items():             # what the polling missed: the guard's own journal lines
        seen.setdefault(k, v - t0)
    frames = cap.stop()
    quiet = [x for x in frames if taken is None or x[0] < taken - 1.0]
    t.rec("SW6.held-silent", "PASS" if not quiet else "FAIL",
          f"frames the primary sent to the ISP side from its start until 1 s before its takeback (held, syncing, ready): {len(quiet)} {quiet[:3]}")
    t.rec("SW6.syncing", "PASS" if "syncing" in seen and "ready" in seen and seen["syncing"] <= seen["ready"] else "FAIL",
          f"`dmzctl ha status` showed syncing at {seen.get('syncing')} s, then ready at {seen.get('ready')} s after the restart")
    if taken and "ready" in seen:
        after = taken - t0 - seen["ready"]
        t.rec("SW6.delay", "PASS" if DELAY - 8 <= after <= DELAY + 60 else "FAIL",
              f"takeback {after:.0f}s after the guard first reported ready (takeback delay {DELAY} s)")
    else:
        t.rec("SW6.delay", "FAIL", f"no takeback within {limit} s (ready after {seen.get('ready')})")
    time.sleep(60)                                    # nothing may move again
    w.stop()
    t.rec("SW6.takeback-once", "PASS" if w.rises == 1 and w.falls == 0 and is_holder() else "FAIL",
          f"{WAN} appeared on hosta {w.rises} time(s) and left {w.falls} (want one takeback, no more); holds it now: {is_holder()}")
    g = garp_formula()
    t.rec("SW6.garp", "PASS" if garp_ok(g, before["garp"], GARPS_PER_PIVOT) else "FAIL", f"gratuitous ARPs counted by hosta for its takeback: {g} (was {before['garp']}; want {GARPS_PER_PIVOT} for the pivot)")
    print(f"pivot lines on hosta since the restart: {pivot_info(pivots_since(before['t']))}", flush=True)
    kv_put(ctx, "w.sw6.done", True)


def sw6_hostb(ctx):
    t = ctx.t
    w = Watch().start()
    idle_until(ctx, "w.sw6.done", 60 + DELAY + 150 + 120)
    w.stop()
    t.rec("SW6.secondary-released", "PASS" if not wan_exists() and not dhcpcd_pids() and w.falls == 1 and w.rises == 0 else "FAIL",
          f"hostb gave up {WAN} once for the takeback (left {w.falls}x, appeared {w.rises}x; now wan={wan_state()}, dhcpcd={dhcpcd_pids()})")


def sw6_obs(ctx):
    pr = observer_start(ctx)
    idle_until(ctx, "w.sw6.done", 60 + DELAY + 150 + 120)
    observer_end(ctx, "SW6.takeback", pr, 30.0, pivots=1)


# ------------------------------------------------------------------ SW7 (R2): both guards and keepalived restarted at once
@signals("w.sw7.done")
def sw7_dut(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me == "hosta":
        kv_put(ctx, "w.sw7.at", time.time() + 10)
    at = kv_get(ctx, "w.sw7.at", 60) or time.time()
    cap = Capture("sw7") if me == "hostb" else None
    before = snap()
    if cap:
        cap.start()
    time.sleep(max(0, at - time.time()))
    L.sh(f"systemctl restart {GUARD}.service keepalived.service")
    t0 = time.time()
    if me == "hosta":
        ok, secs = wait_for(is_holder, 150, 1)
        t.rec("SW7.primary-active", "PASS" if ok else "FAIL", f"hosta is active again {secs:.0f}s after the simultaneous restart (holds {WAN}: {wan_state()})")
        time.sleep(40)                                # the 30 s gratuitous ARP
        g = garp_formula()
        t.rec("SW7.garp", "PASS" if garp_ok(g, before["garp"], GARPS_PER_PIVOT) else "FAIL", f"gratuitous ARPs counted by hosta: {g} (was {before['garp']}; want {GARPS_PER_PIVOT} for the pivot)")
        kv_put(ctx, "w.sw7.done", True)
    else:
        ok, secs = wait_for(lambda: ha_facts(d)["ready"], 150, 3)
        idle_until(ctx, "w.sw7.done", 300)
        frames = cap.stop()
        t.rec("SW7.secondary-silent", "PASS" if not frames else "FAIL",
              f"frames hostb sent to the ISP side during the whole restart: {len(frames)} {frames[:3]}")
        f = ha_facts(d)
        t.rec("SW7.secondary-standby", "PASS" if ok and not wan_exists() and not dhcpcd_pids() and f["state"] == "BACKUP" else "FAIL",
              f"hostb is a ready standby ({f['state']}, ready after {secs:.0f}s), no {WAN}, no dhcpcd")


def sw7_obs(ctx):
    pr = observer_start(ctx)
    idle_until(ctx, "w.sw7.done", 300)
    observer_end(ctx, "SW7", pr, 40.0, pivots=1)


# ------------------------------------------------------------------ SW8 (R3): the active secondary dies while the primary is still syncing
@signals("w.sw8.go")
def sw8_hosta(ctx):
    """Kea is stopped on hosta first, so the guard's sync gate (Kea HA state, bounded 60 s) stays closed long enough to be caught."""
    t, d = ctx.t, ctx.dut
    L.sh("systemctl stop kea-dhcp4")
    revive()
    t0 = time.time()
    ok, secs = wait_for(lambda: ha_facts(d)["syncing"], 45, 0.5)
    kv_put(ctx, "w.sw8.go", {"syncing": bool(ok)})
    t.rec("SW8.syncing", "PASS" if ok else "FAIL", f"the primary showed `syncing` {secs:.1f}s after its restart (hostb holds the WAN)")
    if not ok:
        return
    tk = time.time()
    up, took = wait_for(is_holder, 60, 0.5)
    t.rec("SW8.active", "PASS" if up and took < 30 else "FAIL",
          f"hosta became active {took:.1f}s after the secondary died, while syncing (R-SW-8: a dead peer overrides the gate; the gate is bounded at 60 s)")
    if not up:
        print(f"--- ha status on hosta:\n{ha_facts(d)['text']}", flush=True)


def sw8_hostb(ctx):
    go = kv_get(ctx, "w.sw8.go", 120)
    if isinstance(go, dict) and go.get("syncing"):
        die()
        ctx.t.rec("SW8.killed", "PASS", "info: hostb made dead while the primary was syncing")
    else:
        ctx.t.rec("SW8.killed", "SKIP", "the primary never showed syncing: nothing was killed")


# ------------------------------------------------------------------ SW9 (R4): the flap limit
def sw9_reset(ctx):
    ctx.dut.dmzctl(["ha", "rate-reset"])                  # R-HA-30: both nodes' limiters, so the 2 automatic takebacks are what stops it
    if ctx.node == "hosta":
        rc, out = ctx.dut.dmzctl(["ha", "takeback", "--reset"])
        ctx.t.rec("SW9.reset-first", "PASS" if rc == 0 else "FAIL", f"dmzctl ha takeback --reset before the test: rc={rc} {out[-200:]}")


@signals("w.sw9.obs", "w.sw9.obs-end", "w.sw9.done")
def sw9_hosta(ctx):
    t, d = ctx.t, ctx.dut
    maxn = rigcfg.TAKEBACK["max"]
    quiesce(ctx, step_tag("sw9", 0))
    for k in range(1, maxn + 2):
        die()
        time.sleep(25)                                # hostb takes the WAN
        revive()
        if k <= maxn:
            ok, secs = wait_for(wan_exists, 60 + DELAY * 2 ** k + 240, 1)
            t.rec(f"SW9.takeback-{k}", "PASS" if ok else "FAIL", f"automatic takeback {k} of {maxn} after {secs:.0f}s")
            if not ok:
                print(f"--- ha status on hosta:\n{ha_facts(d)['text']}", flush=True)
                kv_put(ctx, "w.sw9.done", False)
                return
            kv_put(ctx, f"w.sw9.step.{k}", True)      # hostb joins the rendezvous only now: it holds the WAN until takeback k has happened
            quiesce(ctx, step_tag("sw9", k))          # the takeback is complete (hostb released, hosta holds), THEN the primary fails again
            # R-HA-30: each cycle is two role changes of hosta, so the role-change limiter (4 in 10 min) trips after the second takeback and blocks the automatic
            # takeback before the takeback limit (2 per hour) ever refuses one: the status would say "tripped", never "blocked" (run 288). Reset it between the cycles.
            d.dmzctl(["ha", "rate-reset"])
    obs = 60 + DELAY * 2 ** maxn + 60
    kv_put(ctx, "w.sw9.obs", True)
    ok, secs = wait_for(wan_exists, obs, 2)
    f = ha_facts(d)
    t.rec("SW9.stops", "PASS" if not ok else "FAIL",
          f"after {maxn} automatic takebacks the primary {'TOOK THE WAN BACK AGAIN after %.0f s' % secs if ok else 'did not take it back in %d s' % obs}")
    txt = d.dmzctl(["ha", "status"])[1]
    t.rec("SW9.status-says-why", "PASS" if f["blocked"] and f["takebacks"] >= f["max"] and "takeback" in txt.lower() else "FAIL",
          f"guard status: takebacks {f['takebacks']} of {f['max']}, blocked={f['blocked']!r}, failed={f['doc'].get('failed')}; dmzctl ha status mentions takeback: {'takeback' in txt.lower()}")
    kv_put(ctx, "w.sw9.obs-end", True)
    rc, out = d.dmzctl(["ha", "takeback", "--reset"])
    time.sleep(2)
    f2 = ha_facts(d)
    # in delay mode the guard may take the WAN back at once (the primary is ready, its delay has long passed): that is the first takeback of a
    # new count, so the counter restarts at 0 or 1
    t.rec("SW9.reset", "PASS" if rc == 0 and not f2["blocked"] and f2["takebacks"] <= 1 else "FAIL",
          f"--reset: rc={rc}; guard status now takebacks {f2['takebacks']} (0, or 1 if it took the WAN back at once), blocked={f2['blocked']!r}"
          + (f"; dmzctl said: {out.strip()[-300:]!r}" if rc != 0 else ""))    # run 902: rc=1 with no guard log line; the output says which path failed
    rc, out = d.dmzctl(["ha", "takeback"])
    ok2, secs2 = wait_for(is_holder, 90, 1)
    t.rec("SW9.manual", "PASS" if ok2 else "FAIL", f"dmzctl ha takeback (rc={rc}) brought the WAN back to hosta after {secs2:.0f}s")
    kv_put(ctx, "w.sw9.done", True)


def sw9_hostb(ctx):
    t = ctx.t
    quiesce(ctx, step_tag("sw9", 0))
    for k in range(1, rigcfg.TAKEBACK["max"] + 1):
        kv_get(ctx, f"w.sw9.step.{k}", 60 + DELAY * 2 ** k + 300)     # the logical step: hosta has taken the WAN back for the k-th time
        quiesce(ctx, step_tag("sw9", k))
    kv_get(ctx, "w.sw9.obs", 3000)
    w = Watch().start()
    kv_get(ctx, "w.sw9.obs-end", 60 + DELAY * 2 ** rigcfg.TAKEBACK["max"] + 400)
    w.stop()
    t.rec("SW9.secondary-stays", "PASS" if w.always and w.rises == 0 and w.falls == 0 else "FAIL",
          f"hostb kept {WAN} through the whole observation (always there: {w.always}, appeared {w.rises}x, left {w.falls}x)")
    idle_until(ctx, "w.sw9.done", 200)


# ------------------------------------------------------------------ SW10 (R5): manual, then window
@signals("w.sw10m.done")
def sw10_manual_hosta(ctx):
    t, d = ctx.t, ctx.dut
    quiesce(ctx, step_tag("sw10m", 0))
    die()
    time.sleep(25)
    revive()
    ok, secs = wait_for(lambda: ha_facts(d)["ready"], 150, 3)
    t.rec("SW10.manual-ready", "PASS" if ok else "FAIL", f"hosta is a ready standby after {secs:.0f}s (hostb holds the WAN)")
    hold = 2 * DELAY + 40                              # twice the delay of the earlier tests: manual never moves by itself
    moved, secs = wait_for(wan_exists, hold, 2)
    t.rec("SW10.manual-stays", "PASS" if not moved else "FAIL", f"takeback: manual, ready for {hold} s: {'the primary TOOK the WAN after %.0f s' % secs if moved else 'no move'}")
    rc, out = d.dmzctl(["ha", "takeback"])
    ok2, secs2 = wait_for(is_holder, 90, 1)
    t.rec("SW10.manual-command", "PASS" if ok2 else "FAIL", f"dmzctl ha takeback (rc={rc}): hosta holds the WAN after {secs2:.0f}s")
    kv_put(ctx, "w.sw10m.step.1", True)               # hostb joins the rendezvous only after the command: until then it holds the WAN
    quiesce(ctx, step_tag("sw10m", 1))                # the move is complete before anything else happens to hosta
    kv_put(ctx, "w.sw10m.done", True)


def sw10_manual_hostb(ctx):
    quiesce(ctx, step_tag("sw10m", 0))
    ok, secs = wait_for(is_holder, 90, 1)
    ctx.t.rec("SW10.manual-takeover", "PASS" if ok else "FAIL", f"hostb took the WAN {secs:.0f}s after hosta died")
    kv_get(ctx, "w.sw10m.step.1", 2 * DELAY + 400)
    quiesce(ctx, step_tag("sw10m", 1))
    idle_until(ctx, "w.sw10m.done", 2 * DELAY + 400)
    ctx.t.rec("SW10.manual-released", "PASS" if not wan_exists() and not dhcpcd_pids() else "FAIL", f"hostb released {WAN} on the command (wan={wan_state()})")


@signals("w.sw10w.done")
def sw10_window_hosta(ctx):
    t, d = ctx.t, ctx.dut
    quiesce(ctx, step_tag("sw10w", 0))
    die()
    time.sleep(25)
    revive()
    ok, secs = wait_for(lambda: ha_facts(d)["ready"], 150, 3)
    t.rec("SW10.window-ready", "PASS" if ok else "FAIL", f"hosta is a ready standby after {secs:.0f}s (hostb holds the WAN)")
    start, win = window_for(time.time(), tz=node_tz())
    kv_put(ctx, "w.sw10.window", {"start": start, "win": win})
    ok = apply_tb(ctx, "SW10.window.apply", {"mode": "window", "window": win})
    moved = wan_exists()
    t.rec("SW10.window-apply", "PASS" if ok and not moved and time.time() < start else "FAIL",
          f"takeback window {win} applied ({'ok' if ok else 'FAILED'}); {time.time() - start:+.0f} s from the window start; hosta holds the WAN: {moved} (want no)")
    early, secs = wait_for(wan_exists, max(0, start - 5 - time.time()), 2)
    t.rec("SW10.window-closed", "PASS" if not early else "FAIL", f"no takeback before the window opens: {'moved %.0f s into the wait' % secs if early else 'stayed on hostb'}")
    late, secs = wait_for(is_holder, 90 + max(0, start - time.time()), 1)
    off = time.time() - start
    doc = ha_facts()["doc"]
    t.rec("SW10.window-open", "PASS" if late and off <= 95 else "FAIL",
          (f"hosta took the WAN {off:.0f} s after the window start ({win}) while ready (want within 90 s)" if late else
           f"hosta did NOT take the WAN: {off:.0f} s after the window start ({win}) it is still not the holder (wan0 present: {wan_exists()}); "
           f"guard: phase={doc.get('phase')!r} ready={doc.get('ready')!r} mode={doc.get('mode')!r} window={doc.get('window')!r} blocked={doc.get('blocked')!r}"))
    kv_put(ctx, "w.sw10w.step.1", True)               # hostb joins once the window has opened and hosta holds
    quiesce(ctx, step_tag("sw10w", 1))
    kv_put(ctx, "w.sw10w.done", True)


def sw10_window_hostb(ctx):
    quiesce(ctx, step_tag("sw10w", 0))
    w = kv_get(ctx, "w.sw10.window", 400)
    if isinstance(w, dict) and "win" in w:
        apply_tb(ctx, "SW10.window.apply", {"mode": "window", "window": w["win"]})
    ctx.t.rec("SW10.window-holder", "PASS" if is_holder() else "FAIL", f"hostb still holds the WAN after the re-apply: {wan_state()}")
    kv_get(ctx, "w.sw10w.step.1", 900)
    quiesce(ctx, step_tag("sw10w", 1))
    idle_until(ctx, "w.sw10w.done", 900)
    ctx.t.rec("SW10.window-released", "PASS" if not wan_exists() and not dhcpcd_pids() else "FAIL", f"hostb released {WAN} when the window opened (wan={wan_state()})")


# ------------------------------------------------------------------ SW11: the HA link is cut, the LAN path works
def lan_vip():
    return f"{LAN}/24" in L.sh("ip -4 -o addr show dev ens19")[1]


def sw11_dut(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    peer_ha = L.ip_of(other(me), "ens20")
    peer_lan = "192.168.17.3" if me == "hosta" else "192.168.17.2"
    w = Watch().start()
    vip = []
    samples = []
    t0 = time.time()

    def sample(label):
        vip.append(lan_vip())
        samples.append((round(time.time() - t0), label, wan_exists(), vip[-1]))

    try:
        for _ in range(2):
            sample("before")
            time.sleep(2.5)
        cut_link()
        time.sleep(3)
        link = L.ping_stats(peer_ha, 2, wait=1)[1]
        lan = L.ping_stats(peer_lan, 2, wait=1)[1]
        t.rec("SW11.paths", "PASS" if link == 0 and lan == 2 else "FAIL",
              f"during the cut {me} reaches the peer on the HA link {peer_ha}: {link}/2 (want 0) and on the LAN {peer_lan}: {lan}/2 (want 2)")
        for _ in range(11):
            time.sleep(5)
            sample("cut")
        f = ha_facts(d)
        print(f"--- ha status on {me} at the end of the cut:\n{f['text']}", flush=True)
    finally:
        restore_link()
    for _ in range(9):
        time.sleep(5)
        sample("restored")
    ok, secs = wait_for(lambda: ha_facts(d)["ready"], 60, 3)
    w.stop()
    f = ha_facts(d)
    if me == "hosta":
        t.rec("SW11.holder", "PASS" if w.always and w.falls == 0 and all(s[3] for s in samples) else "FAIL",
              f"hosta kept {WAN} and the LAN VIP through the cut and the restore (wan always there: {w.always}, left {w.falls}x; samples {samples[::4]})")
    else:
        t.rec("SW11.no-takeover", "PASS" if w.never and not any(vip) else "FAIL",
              f"hostb never created {WAN} and never held the LAN VIP while the link was cut (wan never there: {w.never}, appeared {w.rises}x; VIP samples {vip})")
    t.rec("SW11.restore", "PASS" if (is_holder() if me == "hosta" else not wan_exists()) and f["state"] == ("MASTER" if me == "hosta" else "BACKUP") else "FAIL",
          f"after the link came back {me} is {f['state']}, ready={f['ready']} (waited {secs:.0f}s), no pivot: appeared {w.rises}x, left {w.falls}x")


def sw11_obs(ctx):
    pr = observer_start(ctx)
    time.sleep(125)
    observer_end(ctx, "SW11", pr, 10.0, pivots=0)


# ------------------------------------------------------------------ SW12: the first-MAC-lock fixture through SW4
def w_sw12_fixture(ctx):
    t = ctx.t
    rc, out = fx("setup", "--mode", "first", "--nic", "ens18")
    t.rec("SW12.fixture", "PASS" if rc == 0 else "FAIL", out[-200:])
    L.ping_stats(IP, 3, ns=ISP_NS)                      # the first frame concerning the subnet is the pair's ARP answer
    ok, secs = wait_for(lambda: fx_status().get("locked"), 30, 1)
    st = fx_status()
    t.rec("SW12.locked", "PASS" if st.get("locked") == SHARED else "FAIL", f"mode first locked to {st.get('locked')} after {secs:.0f}s (want {SHARED})")
    fx("reset-counters")


def w_sw12_check(ctx):
    st = fx_status()
    v = isp_verdict(st, SHARED, [kv_get(ctx, f"w.mac.{n}", 10) for n in ("hosta", "hostb")])
    ctx.t.rec("SW12.one-mac", "PASS" if st.get("locked") == SHARED and not v["others"] and v["drops"] == 0 and not v["node_nics"] else "FAIL",
              f"first-MAC lock {st.get('locked')}: other MACs {v['others'] or 0}, frames dropped {v['drops']} {v['drop_by_mac']}, the nodes' physical NICs {v['node_nics'] or 0}")


# ------------------------------------------------------------------ the end
def d_final(ctx):
    f = ha_facts(ctx.dut)
    print(f"--- ha status on {ctx.node}:\n{f['text']}\n--- pivots: {pivot_info(pivot_lines())}", flush=True)
    ctx.t.rec("final.state", "PASS" if svc(GUARD) and svc("keepalived") else "FAIL", f"{ctx.node}: {GUARD} and keepalived active, state {f['state']}")


# ================================================================== SW13: a changed DHCP pin acts at once on the holder (R-SW-46, Q-HA-35)
PIN_EXTRA = "192.0.2.254"   # a second pinned server that does not exist: the list changes, the ISP's server stays allowed


def sw13_round(ctx, label, servers):
    """Apply the base configuration with wan.dhcp_servers = servers. The holder restarts dhcpcd (a new pid) and has its lease from the ISP again without a
    pivot; the standby has no dhcpcd and no wan0 before and after."""
    import copy
    t, d = ctx.t, ctx.dut
    cfg = copy.deepcopy(ctx.data["base"])
    cfg["wan"]["dhcp_servers"] = servers
    holder, pids0, t0 = is_holder(), set(dhcpcd_pids()), time.time()
    rc, out = d.apply(cfg, label)
    if rc:
        t.rec(f"{label}.restart", "FAIL", f"the apply failed on {ctx.node}")
        return
    if holder:
        ok, secs = wait_for(lambda: is_holder() and set(dhcpcd_pids()) and not (set(dhcpcd_pids()) & pids0), 60, 1)
        env = L.sh("stat -c %Y /var/lib/dmz/wan-lease.env; sed -n 's/^LEASE_SERVER=//p' /var/lib/dmz/wan-lease.env")[1].split()
        fresh = len(env) == 2 and float(env[0]) >= t0 - 1 and env[1] == GW
        lines = pivots_since(t0)
        t.rec(f"{label}.restart", "PASS" if ok and fresh and not lines else "FAIL",
              f"{ctx.node} holds {WAN}: dhcpcd {sorted(pids0)} -> {dhcpcd_pids()} (restarted: {ok}, {secs:.0f} s), lease from {env[1:] or '?'} "
              f"written after the apply: {fresh}, pivots since the apply: {len(lines)}; handler in the apply output: {'restart dhcpcd-wan' in out}")
    else:
        t.rec(f"{label}.standby", "PASS" if not wan_exists() and not dhcpcd_pids() and not pivots_since(t0) else "FAIL",
              f"{ctx.node} does not hold {WAN}: no wan0 ({not wan_exists()}), no dhcpcd ({dhcpcd_pids()}), pivots since the apply: {len(pivots_since(t0))}")


def d_sw13(ctx):
    sw13_round(ctx, "SW13.add", [GW, PIN_EXTRA])
    sw13_round(ctx, "SW13.restore", [GW])


def w_final(ctx):
    rec_arp_who(ctx, "final")
    print("--- fake ISP at the end:\n" + json.dumps(fx_status())[:6000], flush=True)
    ctx.t.rec("final.isp", "PASS", "info: the fixture's final status is in the log")


def blocks():
    def B(name, funcs, timeout=300):
        return Block(name, {k: gated(name, f) for k, f in funcs.items()}, timeout)

    s4_start, s4_check = stats_flow("flow4", "SW4", irtt_event="failover")
    s5_start, s5_check = stats_flow("flow5", "SW5", irtt_event="hard")
    return [
        Block("sw0", {"hostb": sw0, "cliw": sw0}, timeout=300),                              # not gated: it IS the gate
        B("fixture", {"cliw": w_fixture}, 300),
        B("apply", {"dut": d_apply, "cliw": w_prep}, 1500),
        B("sw1", {"dut": d_sw1, "cliw": w_sw1}, 600),
        B("clients", {"cli1": c_clients}, 420),
        B("sw2", {"cli1": c_sw2, "cliw": w_sw2}, 180),
        B("sw3", {"cliw": w_sw3, "dut": d_sw3}, 120),
        B("irtt-server", {"cliw": w_irtt_server}, 60),
        # SW4: soft failover and back (takeback manual)
        B("sw4-quiet", {"dut": pivot_quiet("SW4.pre")}, 120),
        B("sw4-flow", {"cli1": s4_start}, 120),
        B("sw4-soft", {"dut": soft_round("SW4.soft"), "cli1": soft_round("SW4.soft"), "cliw": soft_round("SW4.soft")}, 300),
        B("sw4-ready", {"hosta": ready_wait("hosta")}, 300),
        B("sw4-back", {"dut": back_round("SW4.back"), "cli1": back_round("SW4.back"), "cliw": back_round("SW4.back")}, 300),
        B("sw4-flowcheck", {"cli1": s4_check}, 120),
        # SW5: hard failover (the active node dies)
        B("sw5-flow", {"cli1": s5_start}, 120),
        B("sw5-hard", {"dut": hard_round("SW5.hard"), "cli1": hard_round("SW5.hard"), "cliw": hard_round("SW5.hard")}, 300),
        B("sw5-ready", {"hosta": ready_wait("hosta")}, 300),
        B("sw5-back", {"dut": back_round("SW5.back"), "cli1": back_round("SW5.back"), "cliw": back_round("SW5.back")}, 300),
        B("sw5-flowcheck", {"cli1": s5_check}, 120),
        # SW6 (R1): takeback delay 60 s
        B("sw6-apply", {"dut": reapply("SW6.apply", rigcfg.TAKEBACK)}, 1500),
        B("sw6-settle", {"dut": settle("SW6.pre", manual=False)}, 420),
        B("sw6-die", {"dut": die_round("SW6.die"), "cli1": die_round("SW6.die"), "cliw": die_round("SW6.die")}, 300),
        B("sw6-restart", {"hosta": sw6_hosta, "hostb": sw6_hostb, "cli1": sw6_obs, "cliw": sw6_obs}, 900),
        # SW7 (R2): everything restarted at once
        B("sw7", {"dut": sw7_dut, "cli1": sw7_obs, "cliw": sw7_obs}, 600),
        B("sw7-settle", {"dut": settle("SW7.post", manual=False)}, 420),
        # SW8 (R3): the active secondary dies while the primary syncs
        B("sw8-die", {"dut": die_round("SW8.die"), "cli1": die_round("SW8.die"), "cliw": die_round("SW8.die")}, 300),
        B("sw8-sync", {"hosta": sw8_hosta, "hostb": sw8_hostb}, 400),
        B("sw8-settle", {"dut": settle("SW8.post", manual=False)}, 420),
        # SW9 (R4): the flap limit (max 2 per hour)
        B("sw9-reset", {"dut": sw9_reset}, 120),
        B("sw9", {"hosta": sw9_hosta, "hostb": sw9_hostb}, 3000),
        B("sw9-settle", {"dut": settle("SW9.post", manual=False)}, 420),
        # SW10 (R5): manual, then window
        B("sw10-apply", {"dut": reapply("SW10.manual.apply", MANUAL)}, 1500),
        B("sw10-settle", {"dut": settle("SW10.pre", manual=True)}, 420),
        B("sw10-manual", {"hosta": sw10_manual_hosta, "hostb": sw10_manual_hostb}, 900),
        B("sw10-window", {"hosta": sw10_window_hosta, "hostb": sw10_window_hostb}, 1500),
        B("sw10-restore", {"dut": reapply("SW10.restore.apply", MANUAL)}, 1500),
        B("sw10-settle2", {"dut": settle("SW10.post", manual=True)}, 420),
        # SW11: the HA link is cut
        B("sw11", {"dut": sw11_dut, "cli1": sw11_obs, "cliw": sw11_obs}, 600),
        B("sw11-settle", {"dut": settle("SW11.post", manual=True)}, 420),
        # SW12: the first-MAC-lock fixture through SW4
        B("sw12-fixture", {"cliw": w_sw12_fixture}, 300),
        B("sw12-soft", {"dut": soft_round("SW12.soft"), "cli1": soft_round("SW12.soft"), "cliw": soft_round("SW12.soft")}, 300),
        B("sw12-ready", {"hosta": ready_wait("hosta")}, 300),
        B("sw12-back", {"dut": back_round("SW12.back"), "cli1": back_round("SW12.back"), "cliw": back_round("SW12.back")}, 300),
        B("sw12-check", {"cliw": w_sw12_check}, 120),
        # SW13 (R-SW-46, Q-HA-35): the pinned DHCP servers change on both nodes; only the holder restarts dhcpcd, and nothing pivots
        B("sw13", {"dut": d_sw13}, 1500),
        B("final", {"dut": d_final, "cliw": w_final}, 120),
    ]
