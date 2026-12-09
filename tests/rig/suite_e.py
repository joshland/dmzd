#!/usr/bin/env python3
"""Phase E: C3, a firewall that is configured comes back from a reboot. Four jobs, in a chain, on hostb (and cli1):

    c3-reboot  hostb  apply the base config, record the state, arm a PERSISTENT dead-man timer, reboot
    c3-verify  hostb  starts when the runner is back: boot id, timer still armed, ruleset, units, addresses
    c3-client  cli1   a LAN client behind hostb: DHCP, gateway, DNS, internet through the NAT
    c3-probe   cli1   (beside c3-reboot, scenario normal) a voice irtt stream through hostb across its reboot, judged at the end: `E.irtt.reboot.voice.cli1-cliw`
    c3-finish  hostb  roll back, stop the persistent timer only after the rollback is verified

`c3:` in tests/rig/SUITE picks the scenario (default `normal`):

    normal    the config must be there after the boot, and the timer must not have fired
    broken    the network configuration is moved away before the reboot, so the node boots without an address and
              the runner cannot reach CI; the persistent timer (4 minutes after boot) has to restore the node
    brokenrules  the real ruleset (/etc/dmz/nftables.nft) is corrupted before the reboot: nftables.service must FAIL at boot and
              the hold ruleset (security review SR-003/SR-010) must stay in force: forward drops everything, ssh and icmp
              reach the box, the runner still reaches CI, and a LAN client behind the box cannot get through it

The transient timer of suitelib.DUT.prepare() is lost at reboot, hence the units in /etc/systemd/system here.
Ids are `E.<id>`.
"""
import contextlib
import difflib
import hashlib
import json
import os
import re
import time

import dhcpc
import irttblocks as IB
import irttflow as IF
import rigcfg
import suitelib as L
from types import SimpleNamespace

STATE_FILE = f"{L.STATE}/c3.json"
PTIMER = "rig-c3-deadman"
UNIT_DIR = "/etc/systemd/system"
BREAK_MIN = 4          # `broken`: minutes after boot
NORMAL_MIN = 20        # `normal`: must outlast the verification
GOOD_NFT = f"{L.STATE}/c3-nft.good"      # `brokenrules`: the real ruleset as it was before it was corrupted
NFT_REAL = "/etc/dmz/nftables.nft"
WEB = L.COORD_HOST
LAN_GW = "192.168.17.1"
IRTT_DIR = "/var/tmp/e-irtt"
IRTT_SECONDS = 300             # the stream outlasts the ~25 s between the handshake and the reboot, the reboot and the settle (G's limit is 120 s)
IRTT_MAX_OUTAGE_MS = 120000    # a reboot: the limit of phase G
IRTT_CLIENTS = ["cli1", "cliw"]
KEY_APPLIED, KEY_PROBE = "c3.applied", "c3.probe-up"      # coordinator keys (phase E): hostb says the config is applied, cli1 says the stream runs


def scenario(suite_file):
    try:
        with open(suite_file) as fh:
            for ln in fh:
                if ln.lower().startswith("c3:"):
                    return ln.split(":", 1)[1].strip().lower() or "normal"
    except OSError:
        pass
    return "normal"


# ----------------------------------------------------------------- state
def ruleset():
    """The loaded ruleset without counters and set contents (those change by themselves)."""
    return normalise_ruleset(L.sh("nft -s list ruleset")[1])


def normalise_ruleset(out):
    """Counters and dynamic set contents go: a set's elements line and nft's `# count N` comment appear only while the set holds
    something (run 804: icmp4_src held one element before the reboot and none after)."""
    out = re.sub(r"^[ \t]*elements = \{[^}]*\}[ \t]*\n", "", out, flags=re.S | re.M)
    out = re.sub(r"[ \t]*# count \d+", "", out)
    out = re.sub(r"packets \d+ bytes \d+", "packets 0 bytes 0", out)
    return out


def addresses():
    rc, out = L.sh("ip -j -4 addr show")
    res = {}
    try:
        for i in json.loads(out):
            if i["ifname"] != "lo":
                res[i["ifname"]] = sorted(f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", []))
    except ValueError:
        pass
    return res


def active_units():
    out = L.sh("systemctl list-units --all --plain --no-legend --state=active 'dmz-*' nftables.service "
               "kea-dhcp4.service dnsdist.service knot-resolver.service 'kresd@*' keepalived.service conntrackd.service bird.service")[1]
    return sorted({ln.split()[0] for ln in out.splitlines() if ln.strip()})


WATCH = ["/etc/kea/kea-dhcp4.conf", "/etc/kea", "/etc/dmz/nftables.nft"]


def file_facts():
    """owner, group, mode, size and hash of the files a second apply rewrites: what a boot may have changed."""
    out = {}
    for f in WATCH:
        out[f] = L.sh(f"stat -c '%U:%G %a %s' {f}; test -f {f} && sha256sum {f} | cut -c1-16")[1].replace("\n", " ")
    return out


def snapshot():
    sysctl = L.sh("sysctl -n net.ipv4.ip_forward net.netfilter.nf_conntrack_tcp_loose")[1].split()
    gw, dev = L.default_route()
    return {"files": file_facts(), "ruleset": ruleset(), "addresses": addresses(), "units": active_units(), "route": [gw, dev],
            "sysctl": sysctl, "boot": boot_id(), "time": time.time(),
            "rollbacks": rollback_count()}


def boot_id():
    return open("/proc/sys/kernel/random/boot_id").read().strip()


def rollback_count():
    try:
        return open(f"{L.STATE}/rollback.log").read().count("== rollback done")
    except OSError:
        return 0


def changed_tasks(out):
    """The ansible tasks that reported `changed` (what a second apply should not have done)."""
    task, res = "", []
    for ln in out.splitlines():
        if ln.startswith("TASK"):
            task = ln
        elif ln.startswith("changed:"):
            res.append(f"{task} {ln}"[:200])
    return res


def load():
    with open(STATE_FILE) as fh:
        return json.load(fh)


# ------------------------------------------------------- persistent timer
def arm_persistent(minutes):
    with open(f"{UNIT_DIR}/{PTIMER}.service", "w") as fh:
        fh.write("[Unit]\nDescription=rig C3 dead-man: put the node back as it was\n[Service]\nType=oneshot\n"
                 f"ExecStart={L.ROLLBACK}\nExecStartPost=-/usr/bin/systemctl disable {PTIMER}.timer\n")
    with open(f"{UNIT_DIR}/{PTIMER}.timer", "w") as fh:
        fh.write(f"[Unit]\nDescription=rig C3 dead-man timer (after boot)\n[Timer]\nOnBootSec={minutes}min\n"
                 "[Install]\nWantedBy=timers.target\n")
    L.sh("systemctl daemon-reload")
    rc, out = L.sh(f"systemctl enable {PTIMER}.timer")
    # enabled only, never started now: OnBootSec counts from boot, and this boot is long past (it would fire at once)
    return rc == 0, out


def persistent_state():
    en = L.sh(f"systemctl is-enabled {PTIMER}.timer")[1]
    ac = L.sh(f"systemctl is-active {PTIMER}.timer")[1]
    return en, ac


def drop_persistent():
    L.sh(f"systemctl disable --now {PTIMER}.timer 2>/dev/null; systemctl stop {PTIMER}.service 2>/dev/null")
    for ext in ("service", "timer"):
        try:
            os.remove(f"{UNIT_DIR}/{PTIMER}.{ext}")
        except OSError:
            pass
    L.sh("systemctl daemon-reload; systemctl reset-failed")


# ---------------------------------------------------------------- jobs
PROGRESS = f"{L.STATE}/c3-progress.log"
GO_FILE = f"{L.STATE}/c3-go"


def progress(msg):
    """A line with the time, in the job log and in a file that survives a lost runner (c3-peek prints it)."""
    line = f"{time.strftime('%FT%TZ', time.gmtime())} {msg}"
    print(f"C3 {line}", flush=True)
    with open(PROGRESS, "a") as fh:
        fh.write(line + "\n")


def cmd_peek(a, suite_file):
    """Read-only: what a previous C3 run left on this node (a run that lost its runner has no log of its own)."""
    t = L.Tests("E", a.node)
    for title, cmd in (("uptime and boot id", "uptime -p; cat /proc/sys/kernel/random/boot_id"),
                       ("state files", f"ls -la --time-style=full-iso {L.STATE}"),
                       ("c3 progress", f"cat {PROGRESS} 2>/dev/null | tail -60"),
                       ("c3 state", f"cat {STATE_FILE} 2>/dev/null | head -c 1500"),
                       ("rollback.log", f"tail -40 {L.STATE}/rollback.log 2>/dev/null"),
                       ("timers", f"systemctl list-timers --all --no-pager | grep -E 'rig|NEXT'"),
                       ("persistent timer", f"systemctl is-enabled {PTIMER}.timer; systemctl is-active {PTIMER}.timer; "
                                            f"ls -la {UNIT_DIR}/{PTIMER}.* 2>&1"),
                       ("nft tables", "nft list tables"),
                       ("addresses", "ip -br addr; ip -4 route"),
                       ("network dir", "ls -la /etc/systemd/network /etc/systemd/network.c3-moved 2>&1"),
                       ("journal warnings", "journalctl --since '-3h' -p warning --no-pager -n 80 | cut -c1-220"),
                       ("runner and networkd", "journalctl --since '-3h' --no-pager -u systemd-networkd -u 'forgejo*' "
                                               "-u 'act*' -n 60 | cut -c1-220")):
        print(f"::group::peek: {title}\n" + L.sh(cmd, timeout=60)[1][-4000:] + "\n::endgroup::", flush=True)
    t.rec("C3.peek", "PASS", "printed what is left of earlier C3 runs")
    return t.done()


def irtt_handshake(t, node):
    """hostb: tell c3-probe (cli1) the config is applied, then wait up to 150 s for its irtt stream to run before the reboot; the reboot goes on whatever the answer."""
    if not IF.binary():
        t.skip("C3.irtt.handshake", f"{node}: no irtt binary")
        return
    try:
        sy = L.Sync("E", node, [node], t)
        sy.put(KEY_APPLIED, f"{time.time():.0f}")
        up = sy.get(KEY_PROBE, timeout=150)
    except Exception as ex:                                              # noqa: BLE001
        up = f"{type(ex).__name__}: {ex}"
    t.rec("C3.irtt.handshake", "PASS" if up == "up" else "SKIP", f"the irtt stream on cli1 before the reboot: {up!r} (anything but 'up': no stream, the reboot is not held for it)")


def cmd_probe(a, suite_file):
    """cli1, beside c3-reboot: wait for hostb's config, take a lease behind it, run a voice irtt stream to cliw (the coordinator's irtt server) across hostb's reboot and
    judge it when it ends. The stream is the finding of the reboot as a client sees it: `E.irtt.reboot.voice.cli1-cliw`, max_outage_ms only. c3-client runs after this job."""
    t = L.Tests("E", a.node)
    sc = scenario(suite_file)
    if sc != "normal":
        t.skip("C3.irtt", f"scenario {sc}: no firewall to probe through")
        return t.done()
    ctx = SimpleNamespace(node=a.node, t=t, phase="E")
    sy = L.Sync("E", a.node, [a.node], t)
    c = L.Client(a.node, t)
    state, procs = "skip", []
    try:
        if not IB.have_irtt(ctx, "irtt.reboot.voice"):
            return t.done()
        state = "fail"
        if sy.get(KEY_APPLIED, timeout=420) is None:
            t.rec("irtt.reboot.start", "ERROR", "hostb never said its config was applied")
            return t.done()
        ok, out = c.setup_ns()
        t.rec("irtt.reboot.ns", "PASS" if ok else "FAIL", out)
        if not ok:
            return t.done()
        lease, secs = L.lease_retry("ens19", L.nic_mac("ens19", ns=L.NETNS) or rigcfg.RESERVED_MAC, hostname="c3", ns=L.NETNS, total=120)
        c.lease = lease
        c.configure(lease)
        ip = {"cli1": lease.ip, "cliw": WEB}
        procs = IB.start_probes(ctx, IRTT_CLIENTS, ip, IRTT_DIR, "voice", IRTT_SECONDS, ns=L.NETNS)
        time.sleep(3)
        state = "up"
        sy.put(KEY_PROBE, state)
        t.rec("irtt.reboot.start", "PASS", f"voice stream {lease.ip} -> {WEB} through hostb for {IRTT_SECONDS} s (lease after {secs:.0f} s)")
        for p in procs:
            try:
                p.wait(timeout=IRTT_SECONDS + 60)
            except Exception:                                            # noqa: BLE001
                p.kill()
        IB.verify(ctx, "irtt.reboot.voice", IRTT_CLIENTS, ip, IRTT_DIR, "voice", {"max_outage_ms": IRTT_MAX_OUTAGE_MS}, 30, tag="E.irtt.reboot.voice")
    except (dhcpc.DhcpError, OSError) as ex:
        t.rec("irtt.reboot.start", "FAIL", f"{type(ex).__name__}: {ex}")
    finally:
        if state != "up":
            try:
                sy.put(KEY_PROBE, state)                                 # hostb stops waiting for a stream that will not come
            except Exception:                                            # noqa: BLE001
                pass
        for p in procs:
            if p.poll() is None:
                p.kill()
        if os.path.exists("/run/netns/" + L.NETNS):
            L.sh("ip addr flush dev ens19", ns=L.NETNS)
            c.teardown_ns()
            t.run("C3.irtt.restored", c.restored)
        L.sh(f"rm -rf {IRTT_DIR}", timeout=30)
    return t.done()


def cmd_reboot(a, suite_file):
    """Part 1 on hostb: configure, record, arm, (break), reboot."""
    t = L.Tests("E", a.node)
    d = L.DUT(a.node, t)
    sc = scenario(suite_file)
    t.rec("C3.scenario", "PASS", f"scenario {sc}")
    if sc == "peek":
        t.skip("C3.reboot", "scenario peek: nothing is changed")
        return t.done()
    for stale in (GO_FILE, STATE_FILE):          # nothing of an earlier run may steer this one
        with contextlib.suppress(OSError):
            os.remove(stale)
    progress(f"start, scenario {sc}, boot {boot_id()}")
    if not d.prepare(minutes=15):
        return t.done()
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19")}
    cfg = rigcfg.base(a.node, macs)
    progress("applying the base config")
    rc, _ = d.apply(cfg, "apply")
    progress(f"apply rc={rc}")
    if rc:
        t.rec("C3.apply", "FAIL", "the base config did not apply: not rebooting")
        d.rollback()
        return t.done()
    progress("second apply")
    rc, out, dt = d.ansible()
    progress(f"second apply rc={rc} in {dt:.0f}s")
    m = re.search(r"changed=(\d+)", out)
    if not t.rec("C3.idempotent-before", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
                 f"second apply rc={rc} changed={m.group(1) if m else '?'}"):
        d.rollback()
        return t.done()
    if sc == "normal":
        irtt_handshake(t, a.node)
    time.sleep(10)
    st = snapshot()
    st["scenario"] = sc
    st["minutes"] = BREAK_MIN if sc == "broken" else NORMAL_MIN
    ok_rules = "table inet dmz" in st["ruleset"] and st["units"]
    t.rec("C3.recorded", "PASS" if ok_rules else "FAIL",
          f"{len(st['ruleset'].splitlines())} ruleset lines, units {st['units']}, addresses {st['addresses']}")
    if not ok_rules:
        d.rollback()
        return t.done()
    en = L.sh("systemctl is-enabled nftables.service")[1]
    t.rec("C3.enabled", "PASS" if en == "enabled" else "FAIL", f"nftables.service is {en}")
    ok, out = arm_persistent(st["minutes"])
    if not t.rec("C3.deadman-persistent", "PASS" if ok else "FAIL",
                 f"timer {PTIMER}: fires {st['minutes']} min after boot; {persistent_state()}"):
        drop_persistent()
        d.rollback()
        return t.done()
    if sc == "broken":
        # no network configuration at boot: no address, the runner cannot reach CI
        L.sh("rm -rf /etc/systemd/network.c3-moved && mv /etc/systemd/network /etc/systemd/network.c3-moved "
             "&& mkdir /etc/systemd/network")
        t.rec("C3.broken", "PASS", "network configuration moved away: the node will boot without an address")
    if sc == "brokenrules":
        # a ruleset that cannot load at boot: nft refuses the whole file, so nothing but the hold ruleset can be in force afterwards
        rc, _ = L.sh(f"cp -p {NFT_REAL} {GOOD_NFT} && printf '%s\\n' 'this is not an nft ruleset' >> {NFT_REAL}")
        bad = L.sh(f"nft -c -f {NFT_REAL}")[0] != 0
        t.rec("C3.brokenrules", "PASS" if rc == 0 and bad else "FAIL",
              f"{NFT_REAL} corrupted (nft -c now refuses it: {bad}); the good copy is {GOOD_NFT}")
        if not (rc == 0 and bad):
            L.sh(f"[ -f {GOOD_NFT} ] && cp -p {GOOD_NFT} {NFT_REAL}")
            drop_persistent()
            d.rollback()
            return t.done()
    with open(STATE_FILE, "w") as fh:
        json.dump(st, fh)
    L.sh("sync")
    progress("rebooting")
    t.rec("C3.reboot", "PASS", f"rebooting in 5 s (boot id {st['boot']})")
    # the reboot itself is a plain shell step of the job (genwf.py), as in rig-reboot.yml: a runner that is stopped by
    # the shutdown reports its job as failed at once, which is what starts the verify job. A python process that
    # sleeps through the shutdown made the runner hang until it was killed, and the next jobs never started.
    with open(GO_FILE, "w") as fh:
        fh.write("reboot\n")
    return t.done()


def settle(st, limit=240):
    """Wait for the ruleset and the units that were active before; True when they are."""
    t0 = time.time()
    while time.time() - t0 < limit:
        if "table inet dmz" in L.sh("nft list tables")[1] and not set(st["units"]) - set(active_units()):
            return True, time.time() - t0
        time.sleep(5)
    return False, time.time() - t0


def cmd_verify(a, suite_file):
    t = L.Tests("E", a.node)
    try:
        st = load()
    except (OSError, ValueError):
        t.rec("C3.verify", "ERROR", "no C3 state: the reboot step did not run")
        return t.done()
    took = time.time() - st["time"]
    t.rec("C3.rebooted", "PASS" if boot_id() != st["boot"] else "FAIL",
          f"boot id changed, up {float(open('/proc/uptime').read().split()[0]):.0f} s, "
          f"{took:.0f} s after the reboot was requested")
    if st["scenario"] == "broken":
        return verify_broken(t, st, took)
    if st["scenario"] == "brokenrules":
        return verify_brokenrules(t, st)
    en, ac = persistent_state()
    t.rec("C3.deadman-armed", "PASS" if en == "enabled" and ac == "active" else "FAIL",
          f"persistent timer after the boot: {en}, {ac}")
    ok, dt = settle(st)
    t.rec("C3.settled", "PASS" if ok else "FAIL",
          f"ruleset and units back after {dt:.0f} s; missing {sorted(set(st['units']) - set(active_units()))}")
    cur = snapshot()
    same = cur["ruleset"] == st["ruleset"]
    t.rec("C3.ruleset", "PASS" if same else "FAIL",
          "the loaded ruleset is identical to the one before the reboot" if same else
          "differs:\n" + "\n".join(list(difflib.unified_diff(st["ruleset"].splitlines(), cur["ruleset"].splitlines(),
                                                             "before", "after", lineterm=""))[:60]))
    t.rec("C3.addresses", "PASS" if cur["addresses"] == st["addresses"] else "FAIL",
          f"before {st['addresses']} after {cur['addresses']}")
    t.rec("C3.route", "PASS" if cur["route"] == st["route"] else "FAIL", f"default {st['route']} -> {cur['route']}")
    t.rec("C3.sysctl", "PASS" if cur["sysctl"] == st["sysctl"] else "FAIL",
          f"ip_forward, tcp_loose: {st['sysctl']} -> {cur['sysctl']}")
    t.rec("C3.units", "PASS" if not set(st["units"]) - set(cur["units"]) else "FAIL",
          f"active units after: {cur['units']}")
    ok, o = L.reach_forgejo()
    t.rec("C3.ci", "PASS" if ok else "FAIL", f"CI reachable after the reboot (http {o})")
    t.rec("C3.no-rollback", "PASS" if rollback_count() == st["rollbacks"] else "FAIL",
          "the dead-man timer did not fire")
    if not (ok and same):
        L.diagnose("C3 verify")
    for f in WATCH:
        same = cur["files"][f] == st["files"][f]
        t.rec(f"C3.file {f}", "PASS" if same else "FAIL", f"before: {st['files'][f]} | after: {cur['files'][f]}")
    d = L.DUT(a.node, t)
    rc, out, dt = d.ansible(extra=["--check", "--diff"])
    print("::group::check-mode apply with a diff, after the reboot\n" + out[-6000:] + "\n::endgroup::", flush=True)
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    changed = changed_tasks(out)
    t.rec("C3.idempotent-after", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL",
          f"apply after the reboot rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s {changed}")
    sysd_scan(t, "E", a.node)
    return t.done()


def sysd_scan(t, phase, node):
    """The startup of this boot and the shutdown of the one before (tests/rig/sysdscan.py; owner 2026-11-25): findings as `<phase>.sysd.*`, details to Loki."""
    import sysdscan
    try:
        sysdscan.run(t, phase, node)
    except Exception as ex:    # the scan reads; it must never cost the verify job its other results
        t.rec("sysd.scan", "ERROR", f"{node}: the startup and shutdown scan failed: {ex}")


def chain_body(table, name):
    """The text of one chain of `nft list table` output. Rules hold braces of their own (`type { echo-request, ... }`), so this reads up to
    the next chain, not up to the first closing brace."""
    m = re.search(rf"chain {re.escape(name)} \{{(.*?)(?=\n\tchain |\Z)", table, re.S)
    return m.group(1) if m else None


def verify_brokenrules(t, st, sh=None):
    """The node booted with a ruleset that cannot load: the hold ruleset has to be what is in force."""
    sh = sh or L.sh
    failed = sh("systemctl is-failed nftables.service")[1].strip()
    t.rec("C3.unit-failed", "PASS" if failed == "failed" else "FAIL",
          f"nftables.service is {failed!r}: the real ruleset did not load and the unit says so (systemctl --failed)")
    rc, table = sh("nft list table inet dmz")
    is_hold = rc == 0 and "chain forward" in table and "chain input" in table and "set lan_nets" not in table
    t.rec("C3.hold-in-force", "PASS" if is_hold else "FAIL",
          f"table inet dmz is the hold ruleset ({len(table.splitlines())} lines, no lan_nets set)" if is_hold else f"table inet dmz: rc={rc} {table[:300]!r}")
    fwd, inp = chain_body(table, "forward"), chain_body(table, "input")
    drops = fwd is not None and "policy drop" in fwd and "accept" not in fwd
    t.rec("C3.forward-drops-everything", "PASS" if drops else "FAIL",
          "the forward chain has policy drop and no accept rule" if drops else f"forward chain: {fwd[:200] if fwd else 'missing'!r}")
    t.rec("C3.ssh-and-icmp-allowed", "PASS" if inp and "tcp dport 22 accept" in inp and "icmp" in inp else "FAIL",
          "the hold's input chain accepts tcp/22 and icmp" if inp else "no input chain")
    ipf = sh("sysctl -n net.ipv4.ip_forward")[1].strip()
    t.rec("C3.ip_forward", "PASS" if ipf == "1" else "FAIL",
          f"net.ipv4.ip_forward = {ipf}: the box is still set to route; only the hold's empty forward chain stops it (SR-003)")
    ok, o = L.reach_forgejo() if sh is L.sh else (True, "200")
    t.rec("C3.ci", "PASS" if ok else "FAIL", f"the runner reaches CI through the hold (outbound and replies work; http {o})")
    t.rec("C3.no-rollback", "PASS" if rollback_count() == st["rollbacks"] else "FAIL",
          "the dead-man timer did not fire: the hold kept the node reachable")
    return t.done()


def client_brokenrules(t, a):
    """cli1 behind the node whose real ruleset failed to load: it reaches the box (icmp, ssh), but nothing through it."""
    c = L.Client(a.node, t)
    try:
        ok, out = c.setup_ns()
        t.rec("C3.client.ns", "PASS" if ok else "FAIL", out)
        if not ok:
            return t.done()
        L.sh(f"ip addr add 192.168.17.77/24 dev ens19 && ip link set ens19 up && ip route replace default via {LAN_GW}", ns=L.NETNS)
        t.run("C3.hold.icmp", lambda: (L.ping_stats(LAN_GW, 3, ns=L.NETNS)[1] >= 1, f"ping the box {LAN_GW}: the hold answers echo requests"))
        t.run("C3.hold.ssh", lambda: (L.sh(f"python3 -c \"import socket; socket.create_connection(('{LAN_GW}', 22), 4).close()\"", ns=L.NETNS, timeout=20)[0] == 0,
                                      f"tcp/22 on {LAN_GW} is open (hold_ssh default lan: ssh from the LAN side is admitted, Q-FW-11)"))
        # R-FW-6 / Q-FW-11 = C: the rig config leaves hold_ssh at its default (lan), so ssh from the WAN side (cli1's own NIC, which
        # shares the WAN network with the box) must NOT be admitted while only the hold is in force. With `all` it would be open (metered).
        wan_ip = L.ip_of("hostb")
        mode = rigcfg.base("hostb", {"ens18": "00:00:00:00:00:00", "ens19": "00:00:00:00:00:00"}).get("firewall", {}).get("hold_ssh", "lan")
        want = "open" if mode == "all" else None
        got = L.tcp_probe(wan_ip, 22, timeout=4)
        t.rec("C3.hold.ssh-wan", "PASS" if (got == "open") == (want == "open") else "FAIL",
              f"tcp/22 on the WAN address {wan_ip} from the WAN side: {got} (hold_ssh {mode}: "
              f"{'metered ssh is admitted' if want else 'no ssh from the WAN side'}, R-FW-6)")
        t.run("C3.hold.no-forward", lambda: (L.ping_stats(WEB, 3, ns=L.NETNS)[1] == 0, f"ping cliw {WEB} THROUGH the box gets no answer: nothing is forwarded"))
        st, fl, ans, rc, raw = L.dig(LAN_GW, "git.ashbyte.com", ns=L.NETNS)
        t.rec("C3.hold.no-dns", "PASS" if not (st == "NOERROR" and ans) else "FAIL", f"DNS to the box is not served by the hold: {st}")
    finally:
        L.sh("ip addr flush dev ens19", ns=L.NETNS)
        c.teardown_ns()
        t.run("C3.client.restored", c.restored)
    return t.done()


def verify_broken(t, st, took):
    """The node booted without an address. Only the persistent timer could have brought it back."""
    want = BREAK_MIN * 60
    t.rec("C3.timer-brought-it-back", "PASS" if took >= want - 30 else "FAIL",
          f"the runner came back {took:.0f} s after the reboot request; the timer fires {want} s after boot "
          "(a shorter time means the break did not work)")
    t.rec("C3.rollback-ran", "PASS" if rollback_count() > st["rollbacks"] else "FAIL",
          f"rollback.log: {st['rollbacks']} -> {rollback_count()} completed rollbacks")
    ok, o = L.reach_forgejo()
    gw, dev = L.default_route()
    t.rec("C3.recovered", "PASS" if ok and gw == L.GATEWAY and dev == "ens18" else "FAIL",
          f"CI reachable={ok}, default via {gw} {dev}")
    t.rec("C3.rules-gone", "PASS" if "table inet dmz" not in L.sh("nft list tables")[1] else "FAIL",
          "the firewall rules are removed again")
    t.rec("C3.address", "PASS" if L.ip_of("hostb") in L.sh("ip -4 -o addr show dev ens18")[1] else "FAIL",
          f"{L.ip_of('hostb')} is back on ens18")
    en, ac = persistent_state()
    t.rec("C3.timer-disarmed", "PASS" if en != "enabled" else "FAIL", f"after firing, the timer is {en}, {ac}")
    return t.done()


def cmd_client(a, suite_file):
    """A LAN client behind the rebooted firewall (cli1): it must get a lease and reach the internet."""
    t = L.Tests("E", a.node)
    sc = scenario(suite_file)
    if sc == "brokenrules":
        return client_brokenrules(t, a)
    if sc != "normal":
        t.skip("C3.client", f"scenario {sc}: no firewall to test")
        return t.done()
    c = L.Client(a.node, t)
    try:
        ok, out = c.setup_ns()
        t.rec("C3.client.ns", "PASS" if ok else "FAIL", out)
        if not ok:
            return t.done()
        lease, secs = L.lease_retry("ens19", L.nic_mac("ens19", ns=L.NETNS) or rigcfg.RESERVED_MAC, hostname="c3",
                                    ns=L.NETNS, total=120)
        c.lease = lease
        c.configure(lease)
        t.rec("C3.dhcp", "PASS" if lease.router == [LAN_GW] and LAN_GW in lease.dns else "FAIL",
              f"lease {lease.ip} router {lease.router} dns {lease.dns} after {secs:.0f}s")
        t.run("C3.gw", lambda: (L.ping_stats(LAN_GW, 3, ns=L.NETNS)[1] == 3, f"ping the firewall {LAN_GW}"))
        t.run("C3.nat", lambda: (L.ping_stats(WEB, 3, ns=L.NETNS)[1] == 3, f"ping cliw {WEB} through the firewall"))
        t.run("C3.http", lambda: (L.http_json(WEB, 8081, ns=L.NETNS) is not None, "http to cliw:8081 through the NAT"))
        st, fl, ans, rc, raw = L.dig(LAN_GW, "git.ashbyte.com", ns=L.NETNS)
        t.rec("C3.dns", "PASS" if st == "NOERROR" and ans else "FAIL", f"the firewall's resolver: {st} {ans[:1]}")
    except (dhcpc.DhcpError, OSError) as ex:
        t.rec("C3.dhcp", "FAIL", f"{type(ex).__name__}: {ex}")
    finally:
        L.sh(f"ip addr flush dev ens19", ns=L.NETNS)
        c.teardown_ns()
        t.run("C3.client.restored", c.restored)
    return t.done()


def cmd_finish(a, suite_file):
    """Roll the node back. The persistent timer is stopped only after the rollback is verified."""
    t = L.Tests("E", a.node)
    en, ac = persistent_state()
    t.rec("C3.deadman-before-finish", "PASS" if os.path.exists(f"{UNIT_DIR}/{PTIMER}.timer") else "SKIP",
          f"persistent timer before the rollback: {en}, {ac}")
    if os.path.exists(GOOD_NFT):          # `brokenrules`: put the real ruleset back before the rollback, and clear the failed unit
        rc, _ = L.sh(f"cp -p {GOOD_NFT} {NFT_REAL} && rm -f {GOOD_NFT} && systemctl reset-failed nftables.service")
        t.rec("C3.ruleset-restored", "PASS" if rc == 0 else "FAIL", f"{NFT_REAL} restored from the good copy, nftables.service no longer failed")
    good = L.DUT(a.node, t).rollback() if os.path.exists(L.ROLLBACK) else False
    if good:
        drop_persistent()
        L.sh("rm -rf /etc/systemd/network.c3-moved")
        t.rec("C3.deadman-persistent-stop", "PASS", "rollback verified, persistent timer removed")
    else:
        t.rec("C3.deadman-persistent-stop", "FAIL", "rollback NOT verified: the persistent timer is left in place")
    rc, out = L.sh(f"python3 {L.HERE}/netconf.py {a.node} --check", timeout=120)
    t.rec("C3.baseline", "PASS" if rc == 0 else "FAIL", f"netconf --check: {out[-200:]}")
    return t.done()
