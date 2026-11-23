#!/usr/bin/env python3
"""Stage 1 of the rig test plan: one firewall (DUT) alone. Stdlib only, run as root by rig-stage1.yml.

    stage1.py apply    --node hostc     save state, arm the dead-man timer, write gateway.yml, run the role
    stage1.py peer     --node hostc     from another host: probe the DUT's WAN address
    stage1.py local    --node hostc     on the DUT: ruleset, services, sysctls, counters, idempotency
    stage1.py teardown --node hostc     roll back to the saved state and check the node is back

Every check prints `TEST <id> <PASS|FAIL|SKIP|ERROR> <detail>`; the exit code is 1 if any FAIL/ERROR.
Safety (docs/ci/TEST-PLAN.md 1.4): before the first change a rollback script and a systemd timer
(rig-deadman) are armed, so a DUT that loses its network restores itself without a human; the
role is run with dmz_manage_resolv_conf=false and no NIC renames, so the runner keeps its DNS and
its address on ens18.
"""
import argparse
import errno
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "..", ".."))
STATE = "/var/lib/dmz-rig"
BACKUP = f"{STATE}/backup"
ROLLBACK = f"{STATE}/rollback.sh"
TIMER = "rig-deadman"       # not dmz-*: the rollback script stops dmz-* units and runs inside this one
DEADMAN_MIN = 25
UNITS = ["kea-dhcp4", "dnsdist", "knot-resolver", "kresd@1", "keepalived", "conntrackd", "bird", "nftables"]
results = []


def rec(tid, res, detail=""):
    results.append((tid, res))
    print(f"TEST {tid} {res} {detail}".rstrip(), flush=True)


def sh(cmd, timeout=120, check=False):
    cp = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    out = ((cp.stdout or "") + (cp.stderr or "")).strip()
    if check and cp.returncode:
        raise RuntimeError(f"{cmd}: rc={cp.returncode}: {out[-400:]}")
    return cp.returncode, out


def rig():
    with open(os.path.join(HERE, "rig.json")) as fh:
        return json.load(fh)


def done():
    bad = [t for t, r in results if r in ("FAIL", "ERROR")]
    print(f"SUMMARY pass={sum(r == 'PASS' for _, r in results)} fail={len(bad)} "
          f"skip={sum(r == 'SKIP' for _, r in results)} failed=[{', '.join(bad)}]", flush=True)
    return 1 if bad else 0


def nic_mac(name):
    with open(f"/sys/class/net/{name}/address") as fh:
        return fh.read().strip()


def default_route():
    rc, out = sh("ip -j -4 route show default")
    try:
        r = json.loads(out)[0]
        return r.get("gateway"), r.get("dev")
    except (ValueError, IndexError):
        return None, None


def reach_forgejo():
    """The runner's own lifeline: can this node still reach the CI server?"""
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    rc, out = sh(f"curl -sS -m 8 -o /dev/null -w '%{{http_code}}' https://{host}/")
    return rc == 0 and out[:1] in "23", out


def diagnose(why):
    """Print what a failure needs before the rollback destroys the evidence."""
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    print(f"::group::DIAGNOSTICS ({why})", flush=True)
    for title, cmd in (
        ("ip addr", "ip -br addr; ip -4 route; ip -4 rule"),
        ("nft ruleset", "nft list ruleset | head -300"),
        ("resolvectl", "resolvectl status | head -40; cat /etc/resolv.conf"),
        ("dns via resolved", f"getent ahostsv4 {host}"),
        ("dns direct", f"for s in 172.16.77.11 172.16.77.21 172.16.77.22; do echo $s; dig +time=2 +tries=1 +short @$s {host}; done"),
        ("ping gateway", "ping -c2 -W2 10.77.5.1"),
        ("curl", f"curl -sSv -m 8 -o /dev/null https://{host}/ 2>&1 | head -20"),
        ("conntrack", "conntrack -L 2>&1 | head -20"),
        ("services", "systemctl --no-pager --failed; systemctl is-active nftables kea-dhcp4 dnsdist knot-resolver systemd-networkd systemd-resolved"),
        ("journal", "journalctl -b --no-pager -n 60 -u systemd-networkd -u systemd-resolved -u nftables -u 'dmz-*'"),
    ):
        print(f"--- {title}", flush=True)
        try:
            print(sh(cmd, timeout=60)[1][-3000:], flush=True)
        except Exception as ex:                              # noqa: BLE001
            print(f"({type(ex).__name__}: {ex})", flush=True)
    print("::endgroup::", flush=True)


# ------------------------------------------------------------------ apply ---
ROLLBACK_SH = """#!/bin/sh
# Written by tests/rig/stage1.py. Puts the node back as it was before the rig configured it.
exec >>{state}/rollback.log 2>&1
echo "== rollback $(date -u +%FT%TZ)"
nft delete table inet dmz 2>/dev/null
nft delete table inet dmz_ns 2>/dev/null
for u in $(systemctl list-units --all --plain --no-legend 'dmz-*' | awk '{{print $1}}') {units}; do
    systemctl stop "$u" 2>/dev/null; systemctl disable "$u" 2>/dev/null
done
rm -f /etc/systemd/system/dmz-*.service /etc/systemd/system/dmz-*.timer /etc/sysctl.d/*dmz*.conf
rm -rf /etc/dmz
if [ -d {backup}/network ]; then
    rm -rf /etc/systemd/network && cp -a {backup}/network /etc/systemd/network
fi
if [ -f {backup}/resolv.conf ]; then cp -a --remove-destination {backup}/resolv.conf /etc/resolv.conf; fi
systemctl daemon-reload
networkctl reload
for n in ens18 ens19; do networkctl reconfigure "$n" 2>/dev/null; done
echo "== rollback done"
"""


def cmd_apply(a):
    os.makedirs(BACKUP, exist_ok=True)
    macs = {n: nic_mac(n) for n in ("ens18", "ens19")}
    gw, dev = default_route()
    ok, out = reach_forgejo()
    rec("A8.0", "PASS" if ok else "ERROR", f"CI server reachable before the change (http {out}); default via {gw} {dev}")
    if not ok:
        return done()
    # 1. save what the rollback restores
    for d in ("network",):
        shutil.rmtree(f"{BACKUP}/{d}", ignore_errors=True)
        shutil.copytree(f"/etc/systemd/{d}", f"{BACKUP}/{d}", symlinks=True)
    if os.path.exists("/etc/resolv.conf"):
        sh(f"cp -a --remove-destination -L /etc/resolv.conf {BACKUP}/resolv.conf")
    # 2. rollback script + dead-man timer, armed before anything changes
    with open(ROLLBACK, "w") as fh:
        fh.write(ROLLBACK_SH.format(state=STATE, backup=BACKUP, units=" ".join(UNITS)))
    os.chmod(ROLLBACK, 0o755)
    sh(f"systemctl stop {TIMER}.timer {TIMER}.service 2>/dev/null; systemctl reset-failed {TIMER}.service 2>/dev/null")
    rc, out = sh(["systemd-run", f"--unit={TIMER}", f"--on-active={DEADMAN_MIN}m", ROLLBACK])
    armed = sh(f"systemctl is-active {TIMER}.timer")[1] == "active"
    rec("A8.1", "PASS" if rc == 0 and armed else "FAIL", f"dead-man timer armed for {DEADMAN_MIN} min: {out[-120:]}")
    if not armed:
        return done()
    # 3. config: the example with this node's real MACs, names unchanged (no rename on the management NIC)
    src = os.path.join(ROOT, "examples", "rig", f"gateway-{a.node}.yml")
    text = open(src).read()
    for ph, real in (("02:00:00:cc:00:18", macs["ens18"]), ("02:00:00:cc:00:19", macs["ens19"])):
        text = text.replace(ph, real)
    text = text.replace("name: wan0", "name: ens18").replace("name: lan0", "name: ens19")
    cfg = os.path.join(STATE, f"gateway-{a.node}.yml")
    open(cfg, "w").write(text)
    rc, out = sh([sys.executable, os.path.join(ROOT, "bin", "dmzctl"), "-c", cfg, "validate"])
    rec("B2", "PASS" if rc == 0 else "FAIL", f"generated config validates: {out[-200:]}")
    if rc:
        return done()
    # the rig's default isonet address would sit next to the role's LAN address: drop it (the backup above has it)
    for nic in ("ens19", "ens20"):
        try:
            os.remove(f"/etc/systemd/network/10-rig-{nic}.network")
        except FileNotFoundError:
            pass
    os.makedirs("/etc/dmz", exist_ok=True)
    shutil.copy(cfg, "/etc/dmz/gateway.yml")
    # 4. the role
    t0 = time.time()
    rc, out = sh(["ansible-playbook", "-i", os.path.join(ROOT, "inventory.ini"), os.path.join(ROOT, "site.yml"),
                  "-e", "dmz_manage_resolv_conf=false"], timeout=1200)
    print(out[-6000:])
    rec("C1", "PASS" if rc == 0 else "FAIL", f"first apply rc={rc} in {time.time() - t0:.0f}s")
    # 5. health: still on the network? still reaching CI?
    time.sleep(5)
    ok, out = reach_forgejo()
    gw2, dev2 = default_route()
    rec("C2", "PASS" if ok else "FAIL", f"CI server reachable after apply (http {out}); default via {gw2} {dev2}")
    if not ok:
        diagnose("C2: CI server unreachable after apply")
        print("health check failed: rolling back now", flush=True)
        sh([ROLLBACK])
    return done()


# ------------------------------------------------------------------- peer ---
def find_ip(mac):
    """IP of a MAC on our client net, by ARP scan."""
    rc, out = sh("ip -j -4 route show default")
    dev = default_route()[1]
    rc, out = sh(f"ip -j -4 addr show dev {dev}")
    ai = json.loads(out)[0]["addr_info"][0]
    net = f"{ai['local']}/{ai['prefixlen']}"
    rc, out = sh(["nmap", "-sn", "-n", net], timeout=120)
    cur = None
    for ln in out.splitlines():
        m = re.match(r"Nmap scan report for (\S+)", ln)
        if m:
            cur = m.group(1)
        m = re.match(r"MAC Address: ([0-9A-F:]{17})", ln)
        if m and m.group(1).lower() == mac.lower():
            return cur
    return None


def tcp_probe(ip, port, timeout=3.0):
    """'open', 'refused' (a RST came back), or 'dropped' (silence)."""
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except (socket.timeout, TimeoutError):
        return "dropped"
    except OSError as ex:
        return "refused" if ex.errno == errno.ECONNREFUSED else f"error:{ex.errno}"
    finally:
        s.close()


def cmd_peer(a):
    mac = rig()["macs"][a.node]["ens18"]
    ip = find_ip(mac)
    rec("E0", "PASS" if ip else "ERROR", f"{a.node} WAN address {ip} (MAC {mac})")
    if not ip:
        return done()
    rc, out = sh(["ping", "-c", "3", "-W", "2", ip])
    rec("E1", "PASS" if rc == 0 else "FAIL", "WAN ping answered (icmp is allowed on the WAN)")
    st = tcp_probe(ip, 22)
    rec("E2", "PASS" if st == "open" else "FAIL", f"tcp/22 from the WAN is {st} (wan_to_local has ssh)")
    for port in (80, 443, 53, 3128, 5432):
        st = tcp_probe(ip, port)
        rec(f"E3.{port}", "PASS" if st == "dropped" else "FAIL",
            f"tcp/{port} from the WAN is {st} (default drop must be silent, no RST)")
    rc, out = sh(["nmap", "-n", "-Pn", "-sS", "-p", "1-1024", "--max-retries", "1", "-T4", ip], timeout=300)
    openp = re.findall(r"^(\d+)/tcp\s+open", out, re.M)
    closed = re.search(r"(\d+) closed", out)
    rec("E4", "PASS" if openp == ["22"] and not closed else "FAIL",
        f"nmap 1-1024: open={openp} closed={'yes' if closed else 'none'} (expect only 22 open, the rest filtered)")
    rc, out = sh(["nping", "--udp", "-p", "53", "-c", "2", "--delay", "500ms", ip], timeout=30)
    # before F1: the DNAT to the absent client makes the DUT send ICMP host-unreachable a few seconds later
    rec("E5", "PASS" if "Rcvd: 0" in out else "FAIL", "udp/53 from the WAN gets no reply")
    if "Rcvd: 0" not in out:
        print(out[-1500:], flush=True)
    st8080 = tcp_probe(ip, 8080)
    rec("F1", "PASS" if st8080 in ("dropped", "open") else "FAIL",
        f"tcp/8080 (forwarded to 192.168.88.50, no host there yet): {st8080}")
    return done()


# ------------------------------------------------------------------ local ---
def chain_policy(chain):
    rc, out = sh(f"nft -j list chain inet dmz {chain}")
    try:
        for it in json.loads(out)["nftables"]:
            if "chain" in it:
                return it["chain"].get("policy")
    except (ValueError, KeyError):
        pass
    return None


def cmd_local(a):
    dmzctl = [sys.executable, os.path.join(ROOT, "bin", "dmzctl")]
    pol = {c: chain_policy(c) for c in ("input", "forward", "output")}
    rec("C3", "PASS" if pol == {"input": "drop", "forward": "drop", "output": "accept"} else "FAIL",
        f"base policies {pol}")
    rs = sh("nft list table inet dmz")[1]
    print("::group::ruleset, udp/53 conntrack, nftables.service", flush=True)
    print(sh("nft -a list ruleset")[1][-12000:], flush=True)
    print("--- conntrack udp/53\n" + sh("conntrack -L -p udp --dport 53 2>&1")[1][-1500:], flush=True)
    print("--- ip neigh / rules\n" + sh("ip neigh show dev ens18; ip rule; ip route show table all | head -30")[1], flush=True)
    print("--- nftables.service\n" + sh("systemctl status nftables.service --no-pager -l; systemctl is-enabled nftables.service")[1][-2000:], flush=True)
    print("::endgroup::", flush=True)
    rec("C4", "PASS" if "chain drop_log" in rs else "FAIL", "drop_log chain present")
    rec("C5", "PASS" if re.search(r"tcp dport 22\b", rs) and "icmp" in rs else "FAIL", "ssh and icmp allowed from the WAN")
    rec("C6", "PASS" if re.search(r"dnat ip to 192\.168\.88\.50:80", rs) and "dnat ip to 192.168.88.50:5353" in rs else "FAIL",
        "port forwards 8080->.50:80 and 5353->.50:5353 present")
    m = re.search(r"tcp dport 8080[^\n]*counter packets (\d+)", rs)
    rec("F2", "PASS" if m and int(m.group(1)) > 0 else "FAIL",
        f"forward rule counter after the peer's probe: {m.group(1) if m else 'rule not found'}")
    rec("C7", "PASS" if "dmz-drop" in rs else "FAIL", "drops are logged (dmz-drop prefix)")
    for u in ("kea-dhcp4", "dnsdist", "knot-resolver"):
        st = sh(["systemctl", "is-active", u])[1]
        rec(f"D1.{u}", "PASS" if st == "active" else "FAIL", f"{u} is {st}")
    for k, want in (("net.ipv4.ip_forward", "1"), ("net.ipv6.conf.all.disable_ipv6", "1"),
                    ("net.ipv4.tcp_syncookies", "1"), ("net.ipv4.conf.all.accept_redirects", "0"),
                    ("net.ipv4.conf.all.rp_filter", "1")):
        v = sh(["sysctl", "-n", k])[1]
        rec(f"D2.{k.rsplit('.', 1)[-1]}", "PASS" if v == want else "FAIL", f"{k}={v} (want {want})")
    ls = sh("ss -H -ulnp")[1]
    rec("D3", "PASS" if re.search(r":67\b", ls) else "FAIL", "kea answers DHCP on udp/67")
    rec("D4", "PASS" if re.search(r"192\.168\.88\.1:53\b", sh("ss -H -tuln")[1]) else "FAIL", "resolver listens on 192.168.88.1:53")
    dns = sh("resolvectl dns --no-pager")[1]
    fb = sh("resolvectl status --no-pager | grep -i 'fallback dns'")[1]
    inet = set(json.load(open(os.path.join(HERE, "network.json")))["client_net"]["dns"])
    seen = set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", dns))
    rec("D6", "PASS" if seen <= inet and not re.search(r"fallback dns servers?:\s*\S", fb, re.I) and
        os.path.exists("/etc/systemd/resolved.conf.d/10-rig-dns.conf") else "FAIL",
        f"internal DNS still enforced on the DUT: servers {sorted(seen)}, fallback '{fb.strip()}'")
    lan = sh("ip -j -4 addr show dev ens19")[1]
    rec("D5", "PASS" if "192.168.88.1" in lan else "FAIL", "LAN address 192.168.88.1/24 on ens19")
    for sub in (["validate"], ["status"], ["fw", "show"], ["fw", "counters"], ["conn", "stats"], ["dhcp", "status"],
                ["addr", "list"]):
        rc, out = sh(dmzctl + sub)
        rec("M." + "-".join(sub), "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:120] if out else "")
    rc, out = sh(dmzctl + ["conn", "drops", "--since", "1h"])
    rec("G1", "PASS" if rc == 0 else "FAIL", f"dmzctl conn drops: {len(out.splitlines())} lines")
    # second apply must change nothing
    rc, out = sh(["ansible-playbook", "-i", os.path.join(ROOT, "inventory.ini"), os.path.join(ROOT, "site.yml"),
                  "-e", "dmz_manage_resolv_conf=false"], timeout=900)
    ch = re.search(r"changed=(\d+)", out)
    rec("C8", "PASS" if rc == 0 and ch and ch.group(1) == "0" else "FAIL",
        f"second apply rc={rc} changed={ch.group(1) if ch else '?'}")
    if ch and ch.group(1) != "0":
        print("--- nftables.service after the second apply\n" + sh(
            "systemctl status nftables.service --no-pager -l; systemctl is-enabled nftables.service; "
            "journalctl -u nftables.service --no-pager -n 20")[1][-3000:], flush=True)
        task = ""
        for l in out.splitlines():
            if l.startswith("TASK"):
                task = l
            elif l.startswith("changed:"):
                print(f"CHANGED in {task}\n  {l}\n" + "\n".join(out.split(l, 1)[1].splitlines()[:12]), flush=True)
    ok, o = reach_forgejo()
    rec("C9", "PASS" if ok else "FAIL", f"CI server still reachable (http {o})")
    return done()


# --------------------------------------------------------------- teardown ---
def cmd_teardown(a):
    if not os.path.exists(ROLLBACK):
        rec("T0", "SKIP", "no rollback script: nothing was applied")
        return done()
    # the dead-man timer stays armed until the rollback is verified (below)
    rc, out = sh([ROLLBACK], timeout=120)
    rec("T1", "PASS" if rc == 0 else "FAIL", f"rollback script rc={rc}")
    time.sleep(5)
    rec("T2", "PASS" if "table inet dmz" not in sh("nft list tables")[1] else "FAIL", "table inet dmz is gone")
    ok, o = reach_forgejo()
    rec("T3", "PASS" if ok else "FAIL", f"CI server reachable after rollback (http {o})")
    gw, dev = default_route()
    rec("T4", "PASS" if gw and dev == "ens18" else "FAIL", f"default route {gw} via {dev}")
    for u in ("kea-dhcp4", "dnsdist", "knot-resolver"):
        st = sh(["systemctl", "is-active", u])[1]
        rec(f"T5.{u}", "PASS" if st != "active" else "FAIL", f"{u} is {st} after rollback")
    rec("T6", "PASS" if sh("systemctl is-active docker")[1] != "active" else "FAIL", "docker still off")
    rec("T7", "PASS" if not os.path.exists("/etc/dmz") else "FAIL", "/etc/dmz removed")
    if rc == 0 and ok and gw and dev == "ens18":
        sh(f"systemctl stop {TIMER}.timer")
        rec("T8", "PASS", "rollback verified, dead-man timer stopped")
    else:
        rec("T8", "FAIL", "rollback NOT verified: dead-man timer left armed")
    return done()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["apply", "peer", "local", "teardown"])
    ap.add_argument("--node", required=True, help="the DUT (hostc)")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("stage1: must run as root", file=sys.stderr)
        return 2
    os.makedirs(STATE, exist_ok=True)
    try:
        return {"apply": cmd_apply, "peer": cmd_peer, "local": cmd_local, "teardown": cmd_teardown}[a.cmd](a)
    except Exception as ex:                                    # noqa: BLE001
        rec(f"{a.cmd}.exception", "ERROR", f"{type(ex).__name__}: {ex}")
        if a.cmd == "apply" and os.path.exists(ROLLBACK):
            diagnose(f"apply exception {ex}")
            print("exception during apply: rolling back now", flush=True)
            sh([ROLLBACK])
        return done()


if __name__ == "__main__":
    sys.exit(main())
