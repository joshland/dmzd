#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase IP: cross-rig IPsec site-to-site (R-IPSEC-20), the twin of phase X. Same two sites on the same two rigs (DMZ_RIG_PROFILE=xrig), ids `IP.<id>`.

    site A  the shared-ha rig's pair: hosta = sa-a, hostb = sa-b (VIP-HA with the WAN VIP: the tunnel's local address is `vip`, R-IPSEC-15), cli1 behind them
    site C  the main rig's hostc (single node: local `node`, R-IPSEC-8) with cli2 behind it

The tunnel `ip` is in the configuration from the first apply (rigcfg.ipsec): a pre-shared key file the suite writes on all three firewalls, the same policy
as phase X's WireGuard site, so the same probes (suite_x.probe_s2s) judge both transports and the results compare.

S2S     IP.S2S.*     the SAs are up on the holder and the single node, the standby (hostb) holds none and has no charon (R-IPSEC-15), the XFRM interface
                     exists only in the tunnel's namespace (R-IPSEC-6), cli1 <-> cli2 (http, banner, a large packet with DF), the policy denies tcp/22, and
                     the underlay shows ESP and IKE only (no inner address)
REKEY   IP.REKEY.*   a stream of pings across the tunnel loses nothing across a child-SA rekey and an IKE rekey (the SPI changes)
HA      IP.HA.*      a soft and then a hard failover of the pair under probes from both sites: the new master has the SA, the old one has it back, the
                     standby holds none; the outage per transport is recorded against the limits of phase X, which are placeholders until the first runs
                     set real ones (R-IPSEC-20: "to be set from the first results, not guessed")
PERF    IP.PERF.*    throughput (single stream, four streams), latency idle and the CPU of the firewall, recorded as a baseline, not a gate (R-IPSEC-20)

Not written: IP.REBOOT (a reboot of a firewall needs the reboot mechanics of phase E and the hostb-reboot notice of the campaign), and the WireGuard half of
IP.PERF (phase X and the mesh phases P and Q measure WireGuard; the numbers are compared by hand until one phase does both).
"""
import os
import re
import time

import rigcfg
import suite_b as B
import suite_x as X
import suitelib as L
from suitelib import Block

PARTNERS = X.PARTNERS
NS = L.NETNS
TUN = "ip"                                  # the tunnel's name on all three firewalls
RES = X.RES
NAME = X.NAME
SOFT_LIMIT = X.SOFT_LIMIT                   # placeholders: the first results set the real limits (R-IPSEC-20)
HARD_LIMIT = X.HARD_LIMIT
WINDOW = X.WINDOW
DOWN = X.DOWN
SA_WAIT = 45                                # seconds for the SA to come up after the apply
REKEY_PINGS = 3000                          # at 10 ms: a 30 s stream across both rekeys
PERF_SECONDS = 10
PSK = "dmzd-rig-ip-psk-2026"                # a lab secret for a closed rig


# ------------------------------------------------------------------ helpers (pure ones are tested by tests/test_rig_ipsec.py)
def parse_sas(text):
    """-> {"ike": bool, "child": bool, "ike_id": str|None, "child_spi": str|None, "n": int} from `swanctl --list-sas`."""
    ike = re.search(r"^\S+: #(\d+), ESTABLISHED", text, re.M)
    child = re.search(r"^\s+\S+: #\d+, reqid \d+, INSTALLED", text, re.M)
    spi = re.search(r"^\s+in\s+([0-9a-f]{8})\b", text, re.M)        # `in  c1234567 (-|0x00000001), ...` with an XFRM interface (run 1513)
    return {"ike": bool(ike), "child": bool(child), "ike_id": ike.group(1) if ike else None,
            "child_spi": spi.group(1) if spi else None, "n": len(re.findall(r"^\S+: #\d+, ESTABLISHED", text, re.M))}


LANS = ("192.168.17.", "192.168.88.")
UNDERLAY_FILTER = "esp or udp port 4500 or udp port 500 or net 192.168.17.0/24 or net 192.168.88.0/24"


def underlay_split(text):
    """tcpdump -nn lines of the WAN NIC -> (ESP and IKE packets, the other lines that carry an inner LAN address: plaintext on the underlay)."""
    esp, inner = 0, []
    for line in text.splitlines():
        if " ESP(" in line or re.search(r"\.(500|4500)[ :]", line):
            esp += 1
        elif any(lan in line for lan in LANS):
            inner.append(line.strip()[:160])
    return esp, inner


def loss_of(sent, received):
    """The loss of a ping run as a percentage."""
    return 0.0 if not sent else 100.0 * (sent - received) / sent


def mbit(bps):
    return bps / 1e6


def iperf_bps(doc):
    """Received bits per second of an iperf3 -J document (a TCP test), or 0."""
    try:
        return float(doc["end"]["sum_received"]["bits_per_second"])
    except (KeyError, TypeError, ValueError):
        return 0.0


def sas():
    rc, out = L.sh("swanctl --list-sas 2>&1", timeout=20)
    return parse_sas(out) if rc == 0 else parse_sas("")


def wait_sa(within, newer_ike=None):
    """True once an IKE SA and a child SA are installed (a different IKE SA than newer_ike when given) within `within` seconds."""
    end = time.time() + within
    while time.time() < end:
        s = sas()
        if s["ike"] and s["child"] and (newer_ike is None or s["ike_id"] != newer_ike):
            return True
        time.sleep(1)
    return False


def holds_none():
    """The standby (R-IPSEC-15): no charon answering and no SAs."""
    rc, out = L.sh("systemctl is-active strongswan.service strongswan-starter.service 2>&1", timeout=15)
    active = "active" in out.split() or any(x == "active" for x in out.split())
    return (not active) and not sas()["ike"]


def d_apply(ctx):
    """The shared lab key in /etc/dmz/ipsec (the validator confines the secret to that directory, R-SEC-41), then phase X's apply with phase IP's configuration."""
    os.makedirs("/etc/dmz/ipsec", mode=0o700, exist_ok=True)
    with open(rigcfg.IPSEC_PSK, "w") as fh:
        fh.write(PSK + "\n")
    os.chmod(rigcfg.IPSEC_PSK, 0o600)
    X.d_apply(ctx, rigcfg.ipsec)


# ------------------------------------------------------------------ S2S
def blk_up(ctx):
    """IP.S2S.sa / IP.S2S.standby / IP.S2S.iface / IP.S2S.status / IP.S2S.underlay on the firewalls."""
    t, n = ctx.t, ctx.node
    if n not in ("hosta", "hostb", "hostc"):
        return
    holder = n == "hostc" or X.master_of(ctx)
    if holder:
        t.rec("IP.S2S.sa", "PASS" if wait_sa(SA_WAIT) else "FAIL", f"{n}: an IKE SA and a child SA are installed for {TUN} ({sas()})")
        rc, out = L.sh(f"ip -n ipsec -o link show {TUN}", timeout=15)
        rc2, _ = L.sh(f"ip -o link show {TUN}", timeout=15)
        t.rec("IP.S2S.iface", "PASS" if rc == 0 and rc2 != 0 else "FAIL", f"{n}: the XFRM interface {TUN} is in the namespace ipsec and not in the main one (R-IPSEC-6)")
        rc, out = ctx.dut.dmzctl(["vpn", "status"])
        # report-120: a status that could not ask charon ("n/a (charon not reachable ...)") is no status
        t.rec("IP.S2S.status", "PASS" if rc == 0 and TUN in out and "ipsec" in out.lower() and "not reachable" not in out else "FAIL", out[-300:].replace("\n", " | "))
    else:
        t.rec("IP.S2S.standby", "PASS" if holds_none() else "FAIL", f"{n} is the standby: charon is not running and no SA is held (R-IPSEC-15)")


def blk_probe(ctx, tag="IP.S2S"):
    n = ctx.node
    if n in ("cli1", "cli2"):
        X.probe_s2s(ctx, tag)
    elif n == "hostc" and tag == "IP.S2S":
        # one capture over the clients' probes (run 1513 took the ESP count in a second capture after them: 1 packet); the inner packets are printed
        rc, out = L.sh(f"timeout 8 tcpdump -nn -l -i ens18 '{UNDERLAY_FILTER}' 2>/dev/null", timeout=30)
        esp_n, inner = underlay_split(out)
        ctx.t.rec("IP.S2S.underlay", "PASS" if not inner and esp_n > 0 else "FAIL",
                  f"hostc's WAN NIC carried {esp_n} ESP/IKE packets and {len(inner)} with an inner LAN address (want >0 and 0){': ' + ' | '.join(inner[:5]) if inner else ''}")
    if tag == "IP.S2S" and (n == "hostc" or (n == "hosta" and X.master_of(ctx))):
        if n == "hosta":
            time.sleep(15)          # after the clients' probes
        s2s_diag(n)


# where a packet between the two sites stops (run 1475: the SAs were up, nothing crossed): routes and rules of both namespaces, the XFRM
# interface's counters, the SAs' byte counts and the policies (no key material: the lines with keys are dropped)
S2S_DIAG = [
    "ip -o addr", "ip route", "ip rule", "ip -n ipsec -o addr", "ip -n ipsec route", "ip -n ipsec rule",
    f"ip -n ipsec -s link show {TUN}", "ip netns exec ipsec sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter",
    "ip -s xfrm state | grep -Ev '^\\s*(enc|auth|aead|auth-trunc|comp) '", "ip xfrm policy",
    "ip netns exec ipsec nft list ruleset | head -80", "nft list chain inet dmz forward | head -60",
]


def s2s_diag(n):
    for cmd in S2S_DIAG:
        rc, out = L.sh(cmd, timeout=20)
        print(f"--- s2s diag {n}: {cmd} (rc {rc})\n{out.rstrip()}", flush=True)


# ------------------------------------------------------------------ rekey
def blk_rekey(ctx):
    """cli2 streams pings to cli1 for 30 s; hostc rekeys the child SA at 5 s and the IKE SA at 12 s; nothing may be lost, and the SPIs change."""
    t, n = ctx.t, ctx.node
    if n == "cli2":
        sent, got = L.ping_stats(RES["A"], REKEY_PINGS, interval=0.01, ns=NS, src=RES["C"])
        loss = loss_of(sent, got)
        t.rec("IP.REKEY.loss", "PASS" if got and loss == 0 else "FAIL", f"{got} of {sent} pings crossed the tunnel during two rekeys ({loss:.2f}% lost)")
    elif n == "hostc":
        before = sas()
        time.sleep(5)
        rc1, o1 = L.sh(f"swanctl --rekey --child {TUN} 2>&1", timeout=60)
        time.sleep(7)
        rc2, o2 = L.sh(f"swanctl --rekey --ike {TUN} 2>&1", timeout=60)
        time.sleep(8)
        after = sas()
        t.rec("IP.REKEY.spi", "PASS" if rc1 == 0 and rc2 == 0 and before["child_spi"] and after["child_spi"] != before["child_spi"] else "FAIL",
              f"child SPI {before['child_spi']} -> {after['child_spi']}, IKE SA {before['ike_id']} -> {after['ike_id']} (rc {rc1}, {rc2}: {o1[-80:]!r} {o2[-80:]!r})")
        # both ends initiate and strongSwan keeps both IKE SAs: how many a tunnel has is Q-VPN-5, open (run 1513: 2)
        t.rec("IP.REKEY.one-sa", "PASS" if after["n"] == 1 else ("SKIP" if after["n"] > 1 else "FAIL"),
              f"{after['n']} IKE SA(s) after the rekeys (want one; more than one is Q-VPN-5, open)")


# ------------------------------------------------------------------ failover
def timeline(ctx, label, start_fn, end_fn, limit):
    """WINDOW seconds: baseline, hosta down, hostb takes the pair's addresses and the tunnel, hosta back (preempt). cli1 and cli2 probe across the tunnel;
    the outage of each is recorded against `limit` (a placeholder, see the module docstring)."""
    t, n = ctx.t, ctx.node
    probers = []
    if n == "cli1":
        probers.append(("from-a", L.Prober(lambda: (L.http_json(RES["C"], 80, timeout=1, ns=NS, src=RES["A"]) or {}).get("service") or None, 0.25, ns=NS)))
    if n == "cli2":
        probers.append(("from-c", L.Prober(lambda: (L.http_json(RES["A"], 80, timeout=1, ns=NS, src=RES["C"]) or {}).get("service") or None, 0.25, ns=NS)))
    for _, p in probers:
        p.start()
    t0 = time.time()
    if n == "hosta":
        time.sleep(10)
        start_fn(ctx)
        time.sleep(DOWN)
        st = B.ha_state(ctx.dut)[0]
        t.rec(f"{label}.hosta-state", "PASS" if st in ("BACKUP", "FAULT", "STOP", None) else "FAIL", f"hosta after taking it down: {st}")
        t.rec(f"{label}.hosta-none", "PASS" if holds_none() else "FAIL", "hosta, no longer the master, holds no SA and runs no charon (R-IPSEC-15)")
        end_fn(ctx)
        B.wait_state(ctx.dut, "MASTER", 40)
        t.rec(f"{label}.preempt", "PASS" if B.ha_state(ctx.dut)[0] == "MASTER" else "FAIL", "hosta took the addresses back (preempt)")
        t.rec(f"{label}.sa-back", "PASS" if wait_sa(limit + 15) else "FAIL", "hosta has the SA with hostc again after taking the address back")
    elif n == "hostb":
        time.sleep(26)
        st = B.ha_state(ctx.dut)[0]
        t.rec(f"{label}.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} while hosta is down")
        t.rec(f"{label}.sa-new", "PASS" if wait_sa(limit + 15) else "FAIL", "the new master negotiated the SA with hostc (same identity and key, the VIP moved)")
        time.sleep(max(0, DOWN + 10 + 8 - (time.time() - t0)))
        t.rec(f"{label}.back", "PASS" if B.wait_state(ctx.dut, "BACKUP", 30) == "BACKUP" else "FAIL", "hostb went back to BACKUP")
        t.rec(f"{label}.none", "PASS" if holds_none() else "FAIL", "hostb, the standby again, holds no SA and runs no charon")
    time.sleep(max(0, WINDOW - (time.time() - t0)))
    for name, p in probers:
        p.stop()
        p.join(timeout=5)
        outs = p.outages()
        worst = max((ln for _, ln in outs), default=0.0)
        cnt = len(p.records)
        t.rec(f"{label}.{name}.outage", "PASS" if worst < limit and cnt > 100 else "FAIL",
              f"{cnt} probes, longest outage {worst:.1f}s (placeholder limit {limit:.0f} s), gaps {[(round(s), round(ln, 1)) for s, ln in outs]}")


def blk_soft(ctx):
    timeline(ctx, "IP.HA.soft", B.soft_start, B.soft_end, SOFT_LIMIT)


def blk_hard(ctx):
    timeline(ctx, "IP.HA.hard", B.hard_start, B.hard_end, HARD_LIMIT)


def after(tag):
    def run(ctx):
        if ctx.node in ("cli1", "cli2"):
            blk_probe(ctx, f"{tag}.S2S")
        elif ctx.node == "hosta":
            ctx.t.rec(f"{tag}.S2S.sa", "PASS" if wait_sa(SA_WAIT) else "FAIL", "hosta holds the SA after the failover")
    return run


# ------------------------------------------------------------------ perf
def cpu_times():
    """(busy, total) jiffies from /proc/stat."""
    with open("/proc/stat") as fh:
        v = [int(x) for x in fh.readline().split()[1:]]
    return sum(v) - v[3] - v[4], sum(v)


def blk_perf(ctx):
    """cli1 serves iperf3, cli2 sends: one stream, then four, with hostc's CPU sampled around each, and the idle latency. Baseline numbers for the perf results
    (docs/ci/PERFORMANCE_TEST.md), not a gate: PASS means the tunnel moved data."""
    t, n = ctx.t, ctx.node
    if n == "cli1":
        L.sh("pkill -x iperf3 2>/dev/null; sleep 1", timeout=20)
        L.sh(f"ip netns exec {NS} iperf3 -s -D -B {RES['A']}", timeout=20)
        time.sleep(PERF_SECONDS * 2 + 25)
        L.sh("pkill -x iperf3 2>/dev/null", timeout=20)
    elif n == "cli2":
        time.sleep(5)
        sent, got = L.ping_stats(RES["A"], 20, interval=0.2, ns=NS, src=RES["C"])
        rc, out = L.sh(f"ping -n -q -c 20 -i 0.2 -I {RES['C']} {RES['A']} | tail -1", timeout=60, ns=NS)
        t.rec("IP.PERF.latency", "PASS" if got else "FAIL", f"idle round trip across the tunnel: {out.strip()}")
        import json
        for label, par in (("single", 1), ("parallel", 4)):
            rc, out = L.sh(f"iperf3 -c {RES['A']} -B {RES['C']} -t {PERF_SECONDS} -P {par} -J", timeout=PERF_SECONDS + 30, ns=NS)
            try:
                bps = iperf_bps(json.loads(out))
            except ValueError:
                bps = 0.0
            why = "" if bps > 0 else f" ({out.strip()[-200:]!r})"
            t.rec(f"IP.PERF.{label}", "PASS" if bps > 0 else "FAIL", f"{par} stream(s) cli2 -> cli1 through IPsec: {mbit(bps):.0f} Mbit/s{why}")
            time.sleep(1)
    elif n == "hostc":
        time.sleep(10)
        for label in ("single", "parallel"):
            b0, t0 = cpu_times()
            time.sleep(PERF_SECONDS + 1)
            b1, t1 = cpu_times()
            t.rec(f"IP.PERF.cpu-{label}", "PASS", f"hostc CPU busy {100.0 * (b1 - b0) / max(1, t1 - t0):.0f}% over the {label} run (all cores)")


def blocks():
    B_ = []
    B_.append(Block("apply", {"dut": d_apply, "wan": X.w_prep}, timeout=2400))
    B_.append(Block("ha-up", {"dut": X.d_haup}, timeout=300))
    B_.append(Block("clients", {"client": X.c_clients}, timeout=400))
    B_.append(Block("s2s-up", {"hosta": blk_up, "hostb": blk_up, "hostc": blk_up}, timeout=300))
    B_.append(Block("s2s-probe", {"cli1": blk_probe, "cli2": blk_probe, "hostc": blk_probe}, timeout=300))
    B_.append(Block("rekey", {"cli2": blk_rekey, "hostc": blk_rekey}, timeout=300))
    B_.append(Block("perf", {"cli1": blk_perf, "cli2": blk_perf, "hostc": blk_perf}, timeout=400))
    B_.append(Block("failover-soft", {"hosta": blk_soft, "hostb": blk_soft, "cli1": blk_soft, "cli2": blk_soft, "hostc": blk_soft, "cliw": blk_soft}, timeout=400))
    B_.append(Block("after-soft", {"cli1": after("IP.HA.soft"), "cli2": after("IP.HA.soft"), "hosta": after("IP.HA.soft")}, timeout=300))
    B_.append(Block("failover-hard", {"hosta": blk_hard, "hostb": blk_hard, "cli1": blk_hard, "cli2": blk_hard, "hostc": blk_hard, "cliw": blk_hard}, timeout=400))
    B_.append(Block("after-hard", {"cli1": after("IP.HA.hard"), "cli2": after("IP.HA.hard"), "hosta": after("IP.HA.hard")}, timeout=300))
    return B_
