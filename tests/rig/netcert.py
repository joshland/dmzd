#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Network certification of the rig: can the nodes talk on their private NICs, and do VLANs work on those links (rig-netcert.yml). Stdlib only. Three steps, run on
every node by three sequential jobs, so every node is set up before anyone pings and the cleanup always runs:

    netcert.py setup   --node N   move the node's test NICs (never ens18) into the netns `netcert`, give them test addresses, create the VLAN interfaces
    netcert.py test    --node N   ping every other member of each segment: plain, a 1500-byte frame, VLANs 10 and 20 (and 30 as information), and the tag isolation
    netcert.py cleanup --node N   remove the VLAN interfaces and the netns, hand the NICs back to the host
    netcert.py plan    [--node N] print the addresses (no changes)

Addresses (only inside the netns `netcert`): segment s (1-based, the order in netcert.json), member i (1-based, sorted by name): plain 10.199.s.i/24, VLAN v 10.v.s.i/24.
Isolation: member 1 gets VLAN 40 and member 2 VLAN 50 with addresses in the same subnet 10.40.s.0/24: a ping between them must fail (a mismatched tag must not pass).
Output: `TEST <id> PASS|FAIL|INFO <detail>` lines and a SUMMARY line; exit 1 when any FAIL.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "netcert"
STATE = "/var/lib/dmz-rig/netcert.state.json"
MGMT = "ens18"


def load(path=None):
    with open(path or os.path.join(HERE, "netcert.json")) as fh:
        return json.load(fh)


def plan(cfg):
    """{segment name: {"s": n, "members": {node: {"nic", "i", "plain", "vlan": {v: addr}, "iso": (vid, addr) or None}}}}"""
    out = {}
    iso = cfg.get("isolation") or {}
    for s, seg in enumerate(cfg["segments"], 1):
        mem = {}
        for i, node in enumerate(sorted(seg["members"]), 1):
            nic = seg["members"][node]
            if nic == MGMT:
                raise ValueError(f"{seg['name']}: {node} lists {MGMT}, the management NIC")
            isoent = None
            if iso and i == 1:
                isoent = (iso["a"], f"10.{iso['a']}.{s}.{i}/24")
            if iso and i == 2:
                isoent = (iso["b"], f"10.{iso['a']}.{s}.{i}/24")   # the same subnet as member 1 (10.<a>.s.x): only the tag differs
            mem[node] = {"nic": nic, "i": i, "plain": f"10.199.{s}.{i}/24",
                         "vlan": {v: f"10.{v}.{s}.{i}/24" for v in cfg["vlans"]}, "iso": isoent}
        out[seg["name"]] = {"s": s, "members": mem}
    return out


def ping_received(text):
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def sh(cmd, timeout=60):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def ns(cmd, timeout=60):
    return sh(f"ip netns exec {NS} {cmd}", timeout)


def nic_home(nic):
    """The netns the NIC is in ('' = the root namespace), or None when it is nowhere."""
    if sh(f"ip link show dev {nic}")[0] == 0:
        return ""
    for name in sh("ip netns list")[1].split():
        if sh(f"ip -n {name} link show dev {nic}")[0] == 0:
            return name
    return None


def mine(pl, node):
    return [(seg, d["members"][node]) for seg, d in pl.items() if node in d["members"]]


def cmd_setup(a, cfg):
    pl = plan(cfg)
    entries = mine(pl, a.node)
    if not entries:
        print(f"netcert setup: {a.node} is in no segment of netcert.json")
        return 1
    state = {"moved": []}
    sh(f"ip netns add {NS}")
    ns("ip link set lo up")
    for seg, e in entries:
        nic = e["nic"]
        home = nic_home(nic)
        if home is None:
            print(f"TEST setup.{seg}.nic FAIL [{a.node}] {nic} does not exist on this node (a NIC is missing: the VM needs it hot-plugged or a reboot)")
            return 1
        if home not in ("", NS):
            sh(f"ip -n {home} link set {nic} netns {os.getpid()}")
        if home != NS:
            rc, out = sh(f"ip link set {nic} netns {NS}")
            if rc:
                print(f"TEST setup.{seg}.move FAIL [{a.node}] cannot move {nic}: {out.strip()}")
                return 1
        state["moved"].append({"nic": nic, "from": home})
        ns(f"ip addr flush dev {nic}")
        ns(f"ip link set {nic} up")
        ns(f"ip addr add {e['plain']} dev {nic}")
        for v, addr in e["vlan"].items():
            ns(f"ip link add link {nic} name {nic}.{v} type vlan id {v}")
            ns(f"ip link set {nic}.{v} up")
            ns(f"ip addr add {addr} dev {nic}.{v}")
        if e["iso"]:
            vid, addr = e["iso"]
            ns(f"ip link add link {nic} name {nic}.{vid} type vlan id {vid}")
            ns(f"ip link set {nic}.{vid} up")
            ns(f"ip addr add {addr} dev {nic}.{vid}")
        print(f"TEST setup.{seg} PASS [{a.node}] {nic} in netns {NS}: {e['plain']}, VLANs {sorted(e['vlan'])}")
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as fh:
        json.dump(state, fh)
    time.sleep(3)      # the links come up and the bridge learns the MACs
    return 0


def ping(dst, size=None, src=None, n=3, wait=1, tries=1):
    best = (n, 0, "")
    for _ in range(tries):
        cmd = f"ping -n -q -c {n} -i 0.3 -W {wait}" + (f" -M do -s {size}" if size else "") + (f" -I {src}" if src else "") + f" {dst}"
        rc, out = ns(cmd, timeout=n * (wait + 1) + 10)
        sent, got = ping_received(out)
        best = (sent or n, got, out.strip().splitlines()[-1] if out.strip() else "")
        if got == (sent or n):
            return best
        time.sleep(2)
    return best


def cmd_test(a, cfg):
    pl = plan(cfg)
    entries = mine(pl, a.node)
    if not entries:
        print(f"netcert test: {a.node} is in no segment of netcert.json")
        return 1
    fails = 0

    def rec(tid, ok, detail, info=False):
        nonlocal fails
        word = "INFO" if info else ("PASS" if ok else "FAIL")
        if not ok and not info:
            fails += 1
        print(f"TEST {tid} {word} [{a.node}] {detail}", flush=True)

    for seg, e in entries:
        nic = e["nic"]
        for peer, pe in pl[seg]["members"].items():
            if peer == a.node:
                continue
            pa = pe["plain"].split("/")[0]
            sent, got, _ = ping(pa, tries=5)
            rec(f"{seg}.{a.node}-{peer}.plain", got == sent, f"{nic} to {peer} {pa}: {got} of {sent} answered")
            if got != sent:
                print(f"TEST {seg}.{a.node}-{peer}.rest INFO [{a.node}] MTU and VLAN checks to {peer} skipped: it does not answer on the plain link", flush=True)
                continue
            sent, got, _ = ping(pa, size=1472, tries=2)
            rec(f"{seg}.{a.node}-{peer}.mtu1500", got == sent, f"a 1500-byte frame (ping -s 1472, DF) to {peer}: {got} of {sent} answered")
            for v in cfg["vlans"]:
                va = pe["vlan"][v].split("/")[0]
                sent, got, _ = ping(va, tries=4)
                rec(f"{seg}.{a.node}-{peer}.vlan{v}", got == sent, f"VLAN {v} to {peer} {va}: {got} of {sent} answered", info=(v == cfg["vlans"][-1] and v not in (10, 20)))
            va = pe["vlan"][10].split("/")[0]
            sent, got, _ = ping(va, size=1468, tries=2)
            rec(f"{seg}.{a.node}-{peer}.vlan10.mtu", got == sent, f"a full VLAN frame (inner 1496 bytes, ping -s 1468, DF) to {peer}: {got} of {sent} answered")
            sent, got, _ = ping(va, size=1472, tries=1)
            rec(f"{seg}.{a.node}-{peer}.vlan10.mtu1500", got == sent, f"an inner 1500-byte VLAN frame needs 1504 on the NIC: {got} of {sent} answered", info=True)
        if e["iso"] and e["i"] == 1 and len(pl[seg]["members"]) > 1:
            other = next(pe for pe in pl[seg]["members"].values() if pe["i"] == 2)
            ia = other["iso"][1].split("/")[0]
            sent, got, _ = ping(ia, n=3, wait=1)
            rec(f"{seg}.isolation", got == 0, f"VLAN {e['iso'][0]} to a peer on VLAN {other['iso'][0]} in the same subnet {ia}: {got} of {sent} answered (want 0: a mismatched tag must not pass)")
    print(f"SUMMARY netcert {a.node} fail={fails}", flush=True)
    return 1 if fails else 0


def cmd_cleanup(a, cfg):
    state = {}
    try:
        with open(STATE) as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        pass
    bad = 0
    for m in state.get("moved") or []:
        nic = m["nic"]
        for v in list(cfg["vlans"]) + [cfg["isolation"]["a"], cfg["isolation"]["b"]]:
            ns(f"ip link del {nic}.{v} 2>/dev/null")
        ns(f"ip addr flush dev {nic}")
        sh(f"ip -n {NS} link set {nic} netns {os.getpid()}")
        sh(f"ip link set {nic} up")
        back = sh(f"ip link show dev {nic}")[0] == 0
        print(f"TEST cleanup.{nic} {'PASS' if back else 'FAIL'} [{a.node}] {nic} {'is back on the host' if back else 'did NOT come back to the host (it may be gone with the netns: check the VM)'}")
        bad += 0 if back else 1
    sh(f"ip netns del {NS}")
    try:
        os.remove(STATE)
    except OSError:
        pass
    print(f"TEST cleanup {'PASS' if not bad else 'FAIL'} [{a.node}] {len(state.get('moved') or [])} NIC(s) handled, netns {NS} removed, {bad} not back")
    return 1 if bad else 0


def cmd_plan(a, cfg):
    pl = plan(cfg)
    for seg, d in pl.items():
        for node, e in d["members"].items():
            if a.node and node != a.node:
                continue
            print(f"{seg:16} {node:8} {e['nic']}  {e['plain']:16} vlans {', '.join(f'{v}={x}' for v, x in e['vlan'].items())}" + (f"  iso {e['iso']}" if e["iso"] else ""))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("step", choices=("setup", "test", "cleanup", "plan"))
    ap.add_argument("--node", default=None)
    ap.add_argument("--config")
    a = ap.parse_args(argv)
    if a.node is None and a.step != "plan":
        a.node = os.uname().nodename.split(".")[0].removeprefix("dmz-test").removeprefix("dmz-")
    cfg = load(a.config)
    return {"setup": cmd_setup, "test": cmd_test, "cleanup": cmd_cleanup, "plan": cmd_plan}[a.step](a, cfg)


if __name__ == "__main__":
    sys.exit(main())
