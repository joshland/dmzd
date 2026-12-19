#!/usr/bin/env python3
"""The rig suite: multi-node test stories that run as parallel CI jobs and meet at barriers.

    suite.py coord-start | coord-stop             on cliw: the coordinator and test services
    suite.py story   --phase A|B|C|V|W|S|L|N|K --node NODE  run this node's part of a phase
    suite.py cleanup --phase A|B|C|V|W|S|L|N|K --node NODE   roll the node back (DUT) or restore it (client)

A phase is a list of blocks (suitelib/blocks below). Every node walks the whole list in order; a block
holds one function per node or role, and all nodes meet at a barrier on the coordinator after each
block. So a block is "what everybody does at the same time", which is how a LAN client, a WAN peer and
a firewall test one feature together. A node that dies tells the coordinator and is no longer waited for.

Phases (tests/rig/SUITE selects them: `phases: A B C`):
    A  Rig A: hosta + hostc as firewalls, cli1/cli2 behind them, cliw as the "internet"
       LAN client abilities, DHCP, DNS, firewall, NAT, forwards, SNAT, logging, dmzctl, performance
    B  HA: hosta + hostb as a pair (WAN VIP, LAN VIP), a web service on cli1 with and without HA
    C  VPN: cli1 <-wg-> hosta and cli2 <-wg-> hostc (enrolled with dmz-client), policy, egress
    V  VLAN: hosta's LAN is VLAN 20 on ens19 (`links:`), cli1 is tagged on it (docs/spec/network.md)
    W  HA with a shared WAN port: hosta + hostb behind a fake ISP gateway on cliw (one MAC, one DHCP address, docs/spec/shared-wan.md, ids W.SW<n>.*)
    L  Link-local HA (Q-HA-9) on phase W's fixture: ll paths, `dmzctl ha pair`, wrong key, one path cut, all cut (rig-sa-suite.yml, ids L.<n>)
    N  New features of dmzd 1.24 (docs/ci/RIG-CAMPAIGN-2026-11.md): zone sync, DNS names daemon, advertise_peer, v2 NAT and routes, remote CLI, dmzd-tools
       (rig-suite.yml: vip-ha pair + single; rig-sa-suite.yml: shared-ha pair; ids N.<n>.*)
    K  DHCP/DNS storm (docs/ci/TESTING.md "DHCP/DNS storm"; tests/rig/dhcpstorm.py): thousands of serialized leases in seconds on the vip-ha or shared-ha pair, then the lease names,
       dnsdist's counters, DNS latency, the standby, release and expiry (rig-suite.yml and rig-sa-suite.yml; ids K.<n>.*)
    X  Cross-rig (rig-xrig-suite.yml, profile xrig): the sa pair + sa-cli <-wireguard site-to-site-> hostc + cli2, and cli2 as a road warrior of the pair's VIP
    IP Cross-rig IPsec (same workflow and profile as X, suite_ip.py): the sa pair <-IPsec site-to-site (route-based, strongSwan)-> hostc, rekey, failover, baseline perf (ids IP.<n>.*)
    T  Single-node lane (rig-single-suite.yml, profile single): hostc as the DUT, cli2 (the LAN client) reaches its API from the LAN, clic (the coordinator and the
       WAN-side simulator) probes the WAN side: daemon-path apply, S-2, S-5, S-8, S-10, S-11 and Terraform from the LAN (ids T.<n>)
    U  VLAN on the single lane (same workflow and profile): hostc's LAN is VLAN 20 on ens19 (`links:`), cli2 tagged on it, clic as the "internet" (ids U.<n>)
    MW Multi-WAN on sa-a alone (rig-sa-suite.yml; R-MWAN-9): the WAN on ens18, an uplink on ens21 to rig-sa-isp2's fake ISP, failover and failback
       (suite_mw.py; ids MW<n>.*)
    WT The lease witness dmzd-witness on the shared-ha rig only (rig-sa-suite.yml; witness on sa-cli; WT1 real, WT2..WT7 TODO skips until the owner's answers; ids WT<n>.*;
       two letters because A..Z are all taken)
    I  Features of 2.0.x that so far had unit, netns or local-bed evidence only: the NAT-leak guard, the pair CA, DHCP sent to the VIP, `ha sync push` with the shared token and
       dmz_sync_status, `firewall.local_ports`, LLDP (rig-suite.yml vip-ha pair; rig-sa-suite.yml shared-ha pair, with the overlay-link blocks skipped; ids I<n>.*)
"""
import argparse
import os
import re
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import irttblocks as IB  # noqa: E402
import rigtime  # noqa: E402
import suitelib as L  # noqa: E402

Block, Ctx = L.Block, L.Ctx

SUITE_FILE = os.path.join(HERE, "SUITE")
PHASE_NODES = {
    "A": ["hosta", "hostc", "cli1", "cli2", "cliw"],
    "B": ["hosta", "hostb", "cli1", "cliw"],
    "C": ["hosta", "hostc", "cli1", "cli2", "cliw"],
    "V": ["hosta", "cli1", "cliw"],
    "W": ["hosta", "hostb", "cli1", "cliw"],
    "S": ["hosta", "hostb", "cli1", "cliw"],
    "L": ["hosta", "hostb", "cli1", "cliw"],
    "N": ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"],
    "K": ["hosta", "hostb", "cli1", "cliw"],
    "R": ["hosta", "hostb", "cli1", "cliw"],
    "Z": ["hosta", "hostb", "cli1", "cliw"],
    "H": ["hosta", "hostb", "cli1", "cliw"],
    "O": ["hosta", "hostb", "cli1", "cliw"],
    "SP": ["hosta", "hostb", "cli1", "cli3", "cliw"],
    "J": ["hosta", "hostb", "cliw"],
    "I": ["hosta", "hostb", "cli1", "cliw"],
}
# Phase N on the sa rig (rig-sa-suite.yml) has no hostc and cli2: the barriers must not wait for them.
SA_ONLY_PHASE_NODES = {"WT": ["hosta", "hostb", "cli1", "cliw"],   # phase WT, the lease witness (suite_wt.py): the shared-ha rig only, never part of rig-suite.yml
                       "MW": ["hosta", "cli1", "cliw", "isp2"]}       # phase MW, multi-WAN on sa-a alone (suite_mw.py); isp2 is rig-sa-isp2, the second ISP
SA_PHASE_NODES = {"N": ["hosta", "hostb", "cli1", "cliw"], "H": ["hosta", "hostb", "cli1", "cliw"]}   # phase I has the same four nodes on both rigs
# Phases that run on the cross-rig profile (DMZ_RIG_PROFILE=xrig, workflow rig-xrig-suite.yml); not part of rig-suite.yml, so PHASE_NODES keeps
# agreeing with genwf.PHASES.
XRIG_PHASE_NODES = {
    "X": ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"],
    "IP": ["hosta", "hostb", "cli1", "hostc", "cli2", "cliw"],   # cross-rig IPsec, the twin of X (suite_ip.py)
}
# Phase M: the integration mesh (rig-mesh-suite.yml, profile mesh: rig-1, rig-2 and rig-sa in one run, tests/rig/suite_m.py)
MESH_PHASE_NODES = {"M": ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"],
                    "F": ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"],
                    "G": ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"],
                    "P": ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"],
                    "Q": ["hosta", "hostb", "cli1", "hostc", "cli2", "sa-a", "sa-b", "sa-cli", "sa-isp", "cliw"]}
# Phases T and U: the single-node lane (rig-single-suite.yml, profile single; owner 2026-11-13): hostc is the DUT, cli2 the LAN-side client, clic the coordinator
# and WAN-side simulator. Never part of rig-suite.yml (cliw coordinates there): the guard in cmd_story refuses them on any other profile.
SINGLE_PHASE_NODES = {"T": ["hostc", "cli2", "clic"], "U": ["hostc", "cli2", "clic"], "Y": ["hostc", "cli2", "clic"]}
ALL_PHASE_NODES = {**PHASE_NODES, **SA_ONLY_PHASE_NODES, **XRIG_PHASE_NODES, **MESH_PHASE_NODES, **SINGLE_PHASE_NODES}


def phase_nodes(phase):
    """The nodes that meet at the barriers of a phase on this rig (the sa profile has fewer nodes in phase N)."""
    if os.environ.get("DMZ_RIG_PROFILE") == "sa" and phase in SA_PHASE_NODES:
        return SA_PHASE_NODES[phase]
    return ALL_PHASE_NODES[phase]


def selected_phases():
    try:
        with open(SUITE_FILE) as fh:
            for ln in fh:
                if ln.lower().startswith("phases:"):
                    return ln.split(":", 1)[1].split()
    except OSError:
        pass
    return []


def only_blocks(phase):
    """`only A: apply clients dns` in tests/rig/SUITE restricts phase A to those blocks (for quick iterations)."""
    try:
        with open(SUITE_FILE) as fh:
            for ln in fh:
                if ln.lower().startswith(f"only {phase.lower()}:"):
                    return set(ln.split(":", 1)[1].split())
    except OSError:
        pass
    return None


def role_of(node):
    if node in ("sa-a", "sa-b"):
        return "dut"
    if node == "sa-isp":
        return "wan"
    if node == "isp2":
        return "isp2"          # phase MW's second ISP: its own role, so it never runs the coordinator's "wan" functions
    return "dut" if node.startswith("host") else ("wan" if node in ("cliw", "clic") else "client")


IRTT_PHASES = ("B", "E", "R", "S", "W", "Z")     # the phases that run irtt probes across their failover, reboot or boot events


def run_phase(phase, node, blocks, partners):
    t = L.Tests(phase, node)
    only = only_blocks(phase)
    if only:
        blocks = [b for b in blocks if b.name in only]
        print(f"== only these blocks: {[b.name for b in blocks]}", flush=True)
    nodes = phase_nodes(phase)
    sy = L.Sync(phase, node, nodes, t)
    ctx = Ctx(phase, node, t, sy, partners)
    role = role_of(node)
    print(f"== phase {phase} node {node} ({role}), {len(blocks)} blocks", flush=True)
    sy.start_heartbeat()
    try:
        for b in blocks:
            fn = b.funcs.get(node) or b.funcs.get(role)
            t0 = time.time()
            print(f"::group::block {b.name}", flush=True)
            if role == "dut":
                L.rearm_deadman()
            if fn and not (ctx.broken and role == "dut"):
                try:
                    fn(ctx)
                except Exception as ex:                        # noqa: BLE001
                    traceback.print_exc()
                    t.rec(f"{b.name}.exception", "ERROR", f"{type(ex).__name__}: {ex}")
            print(f"::endgroup::\nblock {b.name} took {time.time() - t0:.0f}s on {node}", flush=True)
            if b.name == "sw11-settle":      # run 125/130/131: hostb gets no release of the next barrier; keep the packets of its coordinator call
                L.sh(f"rm -f /tmp/ct.txt /tmp/nftmon.txt /tmp/bar.txt; (timeout 330 conntrack -E -o timestamp -p tcp --dport 7788 > /tmp/ct.txt 2>&1 &); "
                     f"(timeout 330 nft monitor > /tmp/nftmon.txt 2>&1 &); (timeout 330 sh -c 'while :; do ps -eo pid=,lstart=,args= ; sleep 0.04; done' | awk '!s[$1]++' > /tmp/ps.txt 2>&1 &); (timeout 330 tcpdump -l -U -nn -e -i ens18 -s 120 -c 2500 host {L.COORD_HOST} > /tmp/bar.txt 2>&1 &); sleep 1", timeout=20)
                # the reply to hostb's barrier call was logged and dropped (underlay -> drop_log): was the flow's conntrack entry deleted, or the ruleset swapped?

            if b.name == "sw12-fixture":
                try:
                    barrier_forensics()
                except Exception:                                  # noqa: BLE001
                    traceback.print_exc()
            if not sy.barrier(b.name, b.timeout):
                print(f"barrier {b.name} failed; carrying on", flush=True)
                # run 125/130: hostb never got the release of an already-passed barrier; say what its path to the coordinator looked like
                for cmd in (f"ip route get {L.COORD_HOST}; ip -br addr", f"ss -tni dst {L.COORD_HOST} | head -12",
                            "journalctl -u dmz-ha-guard -u keepalived --no-pager -n 25", "ip neigh show; head -90 /tmp/bar.txt | cut -c1-175",
                            "journalctl -k --no-pager -n 400 | grep -i -E 'dmz|drop|invalid' | tail -25 | cut -c1-230; conntrack -L -p tcp --dport 7788 2>&1 | head; sysctl net.netfilter.nf_conntrack_tcp_loose",
                            "nft list chain inet dmz input 2>&1 | head -60",
                            "grep -c . /tmp/ct.txt; head -60 /tmp/ct.txt | cut -c1-200",
                            "grep -c . /tmp/nftmon.txt; head -40 /tmp/nftmon.txt | cut -c1-160",
                            "journalctl -u rig-coord.service --no-pager -n 60 2>&1 | cut -c1-220; ss -tni src :7788 2>&1 | head -24"):
                    out = L.sh(cmd, timeout=30)[1]
                    print(f"--- {cmd}\n" + (out if len(out) <= 4500 else out[:2200] + "\n[...]\n" + out[-2200:]), flush=True)
    finally:
        sy.dead()
        for th in ctx.threads:
            th.stop()
    return t.done()


def barrier_forensics():
    """Run 140: a mass conntrack DESTROY just after the sw12-fixture barrier call; say which processes started around it (also when the barrier passes)."""
    time.sleep(2)
    print("--- ct events: first DESTROY and counts (always printed)", flush=True)
    print(L.sh("grep -c DESTROY /tmp/ct.txt; grep -c USERSPACE /tmp/ct.txt; grep -m3 DESTROY /tmp/ct.txt | cut -c1-110; date +%s.%N", timeout=20)[1], flush=True)
    ts = [float(x) for x in re.findall(r"^\[(\d+\.\d+)\][^\n]*DESTROY", open("/tmp/ct.txt").read(), re.M)[:1]] if os.path.exists("/tmp/ct.txt") else []
    if ts:
        lo, hi = ts[0] - 3, ts[0] + 3
        keep = []
        for ln in open("/tmp/ps.txt", errors="replace"):
            m = re.match(r"\s*(\d+)\s+(\w{3} \w{3}\s+\d+ [\d:]{8} \d{4})\s+(.*)", ln)
            if m:
                try:
                    t = time.mktime(time.strptime(re.sub(r"\s+", " ", m.group(2)), "%a %b %d %H:%M:%S %Y"))
                except ValueError:
                    continue
                if lo <= t <= hi and not re.search(r"ps -eo pid=|sleep 0\.04|awk !s|sh -c while|timeout 330|conntrack -E|nft monitor|tcpdump -l", m.group(3)):
                    keep.append(f"{m.group(1)} {m.group(2)} {m.group(3)[:150]}")
        print("--- processes started within 2 s of the first DESTROY\n" + "\n".join(keep[:60]), flush=True)


# ---------------------------------------------------------------- commands
def coord_time():
    """R-TIME-15: the coordinator is the rig's time source (rigtime.setup: chrony with `local stratum 8` and `allow` for the rig networks; idempotent). -> True when it serves."""
    ok, detail = rigtime.setup()
    print(f"TEST coord.time {'PASS' if ok else 'FAIL'} the time source of the rig on {L.COORD_HOST}: {detail}", flush=True)
    return ok


def cmd_coord_start(a):
    import coord
    dst = L.stage_scripts()
    L.stop_unit("rig-coord")
    L.stop_unit("rig-iperf")
    L.stop_unit("rig-iperf2")
    ok, out = L.systemd_run("rig-coord", f"python3 {dst}/coord.py --bind {L.COORD_HOST} --name cliw", restart=True)
    ok2, out2 = L.systemd_run("rig-iperf", "iperf3 -s -p 5201")
    ok3, out3 = L.systemd_run("rig-iperf2", "iperf3 -s -p 5202")
    ok2 = ok2 and ok3
    okq, outq = IB.coord_server()          # the far end of the irtt probes of phases B, E, R, Z (irttblocks.py); no binary: they SKIP
    print(f"TEST coord.irtt {'PASS' if okq else 'SKIP' if okq is None else 'FAIL'} irtt server on {L.COORD_HOST}:{IB.F.PORT}: {outq[-120:] if outq else 'running'}")
    for _ in range(20):
        try:
            if coord.call(L.COORD_HOST, {"op": "ping"}, timeout=5).get("ok"):
                for p in ALL_PHASE_NODES:
                    coord.call(L.COORD_HOST, {"op": "reset", "phase": p}, timeout=5)
                print(f"TEST coord.up PASS coordinator and services on {L.COORD_HOST} (iperf3 {'up' if ok2 else 'DOWN'})")
                return 0 if coord_time() else 1
        except OSError:
            pass
        time.sleep(1)
    print(f"TEST coord.up FAIL coordinator did not answer: {out}")
    return 1


def cmd_coord_stop(a):
    L.stop_unit("rig-coord")
    L.stop_unit("rig-iperf")
    L.stop_unit("rig-iperf2")
    L.stop_unit(IB.SERVER_UNIT)
    print("TEST coord.down PASS coordinator stopped")
    ok, detail = rigtime.teardown()
    print(f"TEST coord.time-down {'PASS' if ok else 'FAIL'} {detail}", flush=True)
    return 0 if ok else 1


A8 = f"{L.STATE}/a8.json"


def cmd_a8_break(a):
    """A8 (part 1, on hostb): arm the dead-man timer for 3 minutes, then cut the node off the network."""
    if "D" not in selected_phases():
        print("phase D (A8) not selected")
        return 0
    import json
    t = L.Tests("D", a.node)
    d = L.DUT(a.node, t)
    boot = open("/proc/sys/kernel/random/boot_id").read().strip()
    if not d.prepare(minutes=3):
        return t.done()
    with open(A8, "w") as fh:
        json.dump({"t": time.time(), "boot": boot}, fh)
    t.rec("A8.break", "PASS", "networking on ens18 is cut in 3 s; the dead-man timer must bring it back within 3 minutes")
    L.sh("systemd-run --on-active=3s --unit=rig-a8-break sh -c 'ip route flush default; ip addr flush dev ens18; ip link set ens18 down'")
    time.sleep(240)
    return t.done()


def cmd_a8_verify(a):
    """A8 (part 2): the job only starts once the runner is back; check how it came back."""
    if "D" not in selected_phases():
        print("phase D (A8) not selected")
        return 0
    import json
    t = L.Tests("D", a.node)
    try:
        st = json.load(open(A8))
    except (OSError, ValueError):
        t.rec("A8.verify", "ERROR", "no A8 state: the break step did not run")
        return t.done()
    took = time.time() - st["t"]
    boot = open("/proc/sys/kernel/random/boot_id").read().strip()
    ok, o = L.reach_forgejo()
    gw, dev = L.default_route()
    t.rec("A8.recovered", "PASS" if ok and gw == L.GATEWAY and dev == "ens18" else "FAIL",
          f"CI reachable={ok}, default via {gw} {dev}, {took:.0f}s after the break")
    t.rec("A8.in-window", "PASS" if took < 330 else "FAIL", f"back within the window ({took:.0f}s, timer was 180s)")
    t.rec("A8.no-reboot", "PASS" if boot == st["boot"] else "FAIL", "the node did not reboot")
    t.rec("A8.address", "PASS" if L.ip_of(a.node) in L.sh("ip -4 -o addr show dev ens18")[1] else "FAIL",
          f"{L.ip_of(a.node)} is back on ens18")
    L.DUT(a.node, t).rollback()
    return t.done()


def cmd_c3(a):
    """Phase E (C3): a configured firewall comes back from a reboot. Jobs: c3-reboot (c3-probe beside it), c3-verify, c3-client, c3-finish."""
    if "E" not in selected_phases():
        print("phase E (C3) not selected")
        return 0
    import suite_e
    L.stage_home()
    L.stage_scripts()
    return {"c3-peek": suite_e.cmd_peek, "c3-reboot": suite_e.cmd_reboot, "c3-verify": suite_e.cmd_verify, "c3-client": suite_e.cmd_client,
            "c3-probe": suite_e.cmd_probe, "c3-finish": suite_e.cmd_finish}[a.cmd](a, SUITE_FILE)


def cmd_boot(a):
    """Phase Z, after the reboots (genwf.py boot chain): boot-verify, boot-arm, boot-quiesce, boot-client, boot-revive. Reboots a node (boot-arm): announce first."""
    if "Z" not in selected_phases():
        print("phase Z (boot timing, reboots) not selected")
        return 0
    import suite_r
    return suite_r.cmd_boot(a)


def load_phase(phase):
    if phase == "A":
        import suite_a as m
    elif phase == "B":
        import suite_b as m
    elif phase == "V":
        import suite_v as m
    elif phase == "W":
        import suite_w as m
    elif phase == "S":
        import suite_s as m
    elif phase == "L":
        import suite_l as m
    elif phase == "N":
        import suite_n as m
    elif phase == "K":
        import suite_k as m
    elif phase == "R":
        import suite_r as m
    elif phase == "Z":
        import suite_z as m
    elif phase == "H":
        import suite_h as m
    elif phase == "O":
        import suite_o as m
    elif phase == "J":
        import suite_j as m
    elif phase == "I":
        import suite_i as m
    elif phase == "WT":
        import suite_wt as m
    elif phase == "MW":
        import suite_mw as m
    elif phase == "SP":
        import suite_sp as m
    elif phase == "X":
        import suite_x as m
    elif phase == "IP":
        import suite_ip as m
    elif phase == "M":
        import suite_m as m
    elif phase == "T":
        import suite_t as m
    elif phase == "U":
        import suite_u as m
    elif phase == "Y":
        import suite_y as m
    elif phase in ("F", "G"):
        import suite_f as m_f
        import suite_g as m_g
        m = m_f if phase == "F" else m_g
    elif phase == "P":
        import suite_p as m
    elif phase == "Q":
        import suite_q as m
    else:
        import suite_c as m
    return m


def ensure_coord():
    """On cliw, before a phase: the coordinator must be up; if it died, say why and start it again."""
    st = L.sh("systemctl is-active rig-coord.service")[1]
    if st == "active":
        print("coordinator: active")
        return
    print(f"::group::coordinator is {st}: diagnostics")
    for cmd in ("systemctl status rig-coord.service --no-pager -l | head -20",
                "journalctl -u rig-coord.service --no-pager -n 40",
                "journalctl -k --no-pager -n 400 | grep -i -E 'oom|out of memory|killed process' | tail -5",
                "free -m; uptime"):
        print(f"--- {cmd}\n" + L.sh(cmd, timeout=30)[1][-2500:], flush=True)
    print("::endgroup::")
    cmd_coord_start(None)


def cmd_story(a):
    if a.phase not in selected_phases():
        print(f"phase {a.phase} not selected in tests/rig/SUITE: nothing to do")
        return 0
    if a.phase in SA_ONLY_PHASE_NODES and os.environ.get("DMZ_RIG_PROFILE") != "sa":
        print(f"phase {a.phase} runs on the shared-ha rig only (DMZ_RIG_PROFILE=sa, workflow rig-sa-suite.yml)")
        return 2
    if a.phase in XRIG_PHASE_NODES and os.environ.get("DMZ_RIG_PROFILE") != "xrig":
        print(f"phase {a.phase} runs on the cross-rig profile only (DMZ_RIG_PROFILE=xrig, workflow rig-xrig-suite.yml)")
        return 2
    if a.phase in SINGLE_PHASE_NODES and os.environ.get("DMZ_RIG_PROFILE") != "single":
        print(f"phase {a.phase} runs on the single-node lane only (DMZ_RIG_PROFILE=single, workflow rig-single-suite.yml)")
        return 2
    if a.phase in MESH_PHASE_NODES and os.environ.get("DMZ_RIG_PROFILE") != "mesh":
        print(f"phase {a.phase} runs on the mesh profile only (DMZ_RIG_PROFILE=mesh, workflow rig-mesh-suite.yml)")
        return 2
    L.stage_home()
    L.stage_scripts()
    if a.node == "cliw":
        ensure_coord()
    m = load_phase(a.phase)
    return run_phase(a.phase, a.node, m.blocks(), m.PARTNERS)


def cmd_cleanup(a):
    if a.phase not in selected_phases():
        print(f"phase {a.phase} not selected: nothing to clean up")
        return 0
    t = L.Tests(a.phase, a.node)
    role = role_of(a.node)
    if a.phase == "M":
        import suite_m
        return suite_m.cleanup(a.node, t)
    if a.phase == "T":
        import suite_t
        return suite_t.cleanup(a.node, t)
    if a.phase == "MW":
        import suite_mw
        return suite_mw.cleanup(a.node, t)
    if a.phase == "U":
        import suite_u
        return suite_u.cleanup(a.node, t)
    if a.phase == "Y":
        import suite_y
        return suite_y.cleanup(a.node, t)
    if a.phase == "H":
        import suite_h
        return suite_h.cleanup(a.node, t)
    if a.phase == "O":
        import suite_o
        return suite_o.cleanup(a.node, t)
    if a.phase == "J":
        import suite_j
        return suite_j.cleanup(a.node, t)
    if a.phase == "I":
        import suite_i
        return suite_i.cleanup(a.node, t)
    if a.phase == "SP":
        import suite_sp
        return suite_sp.cleanup(a.node, t)
    if a.phase == "WT":
        import suite_wt
        return suite_wt.cleanup(a.node, t)
    if a.phase in ("F", "G"):
        import suite_f
        return suite_f.cleanup(a.node, t)
    if a.phase in ("P", "Q"):
        import suite_perf
        return suite_perf.cleanup(a.node, t)
    if a.phase in IRTT_PHASES and role != "dut":
        if role == "client":
            IB.stop()                                  # the probes of B, E, R, W, Z, S; cliw's servers are units: a block's goes here, the coordinator's at coord-stop
        IB.stop_units()
        L.sh("rm -rf /var/tmp/*-irtt", timeout=30)
    if a.phase == "Z" and role == "dut":
        import suite_r
        suite_r.pre_cleanup(a.node, t)             # the persistent dead-man timer, the boot probe unit and a dark node go before the rollback
    if role == "dut":
        if os.path.exists(L.ROLLBACK):
            L.DUT(a.node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif role == "client":
        c = L.Client(a.node, t)
        L.sh("ip link del wgr0 2>/dev/null")
        for u in ("rig-cli-ext", "rig-cli1-tun"):
            L.stop_unit(u)
        L.sh(f"ip addr del {L.SPARES[3]}/24 dev ens18 2>/dev/null")
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        L.sh(f"ip addr del {L.SPARES[3]}/24 dev ens18 2>/dev/null")                                                # phase N, the second source address
        L.sh("ip link del wgr0 2>/dev/null; ip link del wgi0 2>/dev/null; ip link del wgb0 2>/dev/null")
        L.sh("ip -6 addr del fd00:77::165/64 dev ens18 2>/dev/null; ip -6 route del fd00:20::/64 2>/dev/null")     # phase V, IPv6
        L.sh("ip link del rigfix 2>/dev/null; ip -6 addr del 2001:db8:6:ffff::1/128 dev lo 2>/dev/null")       # phase V, 6in4
        for u in ("rig-broker", "rig-v6web", "rig-v6hold"):
            L.stop_unit(u)
        for u in ("rig-cliw-sniff", "rig-cliw-tun", "rig-cliw-iso", "rig-bird-fix", "rig-stress-srv", "rig-stress-iperf"):
            L.stop_unit(u)
        L.sh(f"{sys.executable} {HERE}/ispfix.py teardown; ip link del swm0 2>/dev/null; ip netns del ispt 2>/dev/null")      # phase W, the fake ISP
        t.skip("cleanup", "cliw keeps the coordinator until the last phase")
    return t.done()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["coord-start", "coord-stop", "story", "cleanup", "a8-break", "a8-verify",
                                       "c3-peek", "c3-reboot", "c3-verify", "c3-client", "c3-probe", "c3-finish",
                                       "boot-arm", "boot-verify", "boot-quiesce", "boot-client", "boot-revive"])
    ap.add_argument("--phase", choices=sorted(ALL_PHASE_NODES))
    ap.add_argument("--node")
    ap.add_argument("--case", default="")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("suite: must run as root", file=sys.stderr)
        return 2
    os.makedirs(L.STATE, exist_ok=True)
    return {"coord-start": cmd_coord_start, "coord-stop": cmd_coord_stop,
            "story": cmd_story, "cleanup": cmd_cleanup, "a8-break": cmd_a8_break,
            "a8-verify": cmd_a8_verify, "c3-peek": cmd_c3, "c3-reboot": cmd_c3, "c3-verify": cmd_c3, "c3-client": cmd_c3,
            "c3-probe": cmd_c3, "c3-finish": cmd_c3, "boot-arm": cmd_boot, "boot-verify": cmd_boot, "boot-quiesce": cmd_boot, "boot-client": cmd_boot,
            "boot-revive": cmd_boot}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
