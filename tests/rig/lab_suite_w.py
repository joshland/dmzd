#!/usr/bin/env python3
"""Rehearsal of phase W's cliw and hostb code in the namespace lab (run INSIDE `unshare -Urnm`; tests/test_rig_ispfix.py does): the real
coordinator, the real Sync/Ctx, SW0 on two "machines" at once (hostb in ns n2, cliw in the main namespace), the fixture block, a node (ns n1)
that takes the lease and sends its gratuitous ARPs, then SW1/SW2/SW3 as cliw judges them. Prints `OK name` / `FAIL name detail`.
With `--run NODE BLOCKFUNC` it is the driver that runs one block function of suite_w in the current namespace."""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import coord  # noqa: E402
import ispfix as F  # noqa: E402
import lab_ispfix as LI  # noqa: E402
import suite_w as W  # noqa: E402
import suitelib as L  # noqa: E402

STATE = os.environ.get("ISPFIX_LAB_STATE") or __import__("tempfile").mkdtemp(prefix="ispfix-labw-")


def driver(node, name):
    W.FIX = os.path.join(HERE, "ispfix.py")
    W.FX_EXTRA = ["--no-systemd", "--state", STATE]
    t = L.Tests("W", node)
    sy = L.Sync("W", node, ["hosta", "hostb", "cli1", "cliw"], t)
    ctx = L.Ctx("W", node, t, sy, W.PARTNERS)
    getattr(W, name)(ctx)
    return t.done()


def run_block(ns, node, name):
    os.environ["ISPFIX_LAB_STATE"] = STATE                      # the drivers share the state dir of this run
    cmd = [sys.executable, os.path.abspath(__file__), "--run", node, name]
    if ns:
        cmd = ["ip", "netns", "exec", ns] + cmd
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def finish(p):
    out = p.communicate(timeout=240)[0]
    return out


def main():
    LI.build()
    LI.sh("ip link set lo up")
    LI.spawn("net", os.path.join(HERE, "coord.py"), "--no-ctl", "--bind", "10.200.0.2", "--name", "inet", "--http", "8083")
    LI.PROCS.append(subprocess.Popen([sys.executable, os.path.join(HERE, "coord.py"), "--bind", L.COORD_HOST, "--name", "cliw"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(1)
    LI.sh(f"mkdir -p {STATE}")
    L.sh("true")
    # SW0 on both machines at once
    pb, pc = run_block("n2", "hostb", "sw0"), run_block(None, "cliw", "sw0")
    ob, oc = finish(pb), finish(pc)
    LI.check("sw0-hostb", "SW0.mac-hostb PASS" in ob, ob[-500:])
    LI.check("sw0-cliw", "SW0.mac-cliw PASS" in oc, oc[-500:])
    gate = coord.call(L.COORD_HOST, {"op": "get", "phase": "W", "k": "w.gate", "timeout": 2})
    LI.check("sw0-gate-ok", gate.get("v") == "ok", gate)
    LI.check("sw0-cleans-up", "swm0" not in LI.sh("ip -br link") and "swm0" not in LI.sh("ip -n n2 -br link")
             and LI.sh("sysctl -n net.ipv4.conf.ens18.arp_ignore") == "0", LI.sh("ip -br link"))
    # the fixture block
    oc = finish(run_block(None, "cliw", "w_fixture"))
    LI.check("fixture-block", "SW1.fixture PASS" in oc and "SW1.fixture-selftest PASS" in oc and "SW1.fixture-services PASS" in oc, oc[-700:])
    # a node takes the lease and announces itself (the real nodes have IPv6 off on the underlay, R-SW-3: do the same here, count from now on)
    for ns in ("n1", "n2"):
        LI.sh(f"ip netns exec {ns} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    W.FIX, W.FX_EXTRA = os.path.join(HERE, "ispfix.py"), ["--no-systemd", "--state", STATE]
    W.fx("reset-counters")
    LI.wan_up("n1", W.SHARED)
    ls = LI.lease_in("n1", W.SHARED, hostname="rig-hosta")
    LI.sh(f"ip -n n1 addr add {ls.ip}/24 dev wan0; ip -n n1 route add default via {W.GW}")
    for _ in range(4):
        LI.sh(f"ip netns exec n1 arping -U -c 1 -I wan0 {W.IP}", check=False)
    for n, ns in (("hosta", "n1"), ("hostb", "n2")):
        mac = LI.sh(f"ip -n {ns} -j link show ens18")
        import json
        coord.call(L.COORD_HOST, {"op": "put", "phase": "W", "k": f"w.mac.{n}", "v": json.loads(mac)[0]["address"]})
    for name, want in (("w_sw1", ("SW1.isp-lease PASS", "SW1.isp-sees PASS")), ("w_sw2", ("SW2.cliw-sees PASS",)),
                       ("w_sw3", ("SW3.one-mac PASS", "SW3.nodes-silent PASS", "SW3.no-signalling PASS", "SW3.dhcp PASS"))):
        oc = finish(run_block(None, "cliw", name))
        LI.check(f"cliw-{name}", all(w in oc for w in want), oc[-900:])
    # a foreign MAC from the pair's side is what SW3 must catch
    LI.sh(f"ip -n n2 link add fm0 link ens18 address {LI.FOREIGN} type macvlan mode private; ip -n n2 link set fm0 up; ip -n n2 addr add 100.64.77.77/24 dev fm0")
    LI.sh(f"ip netns exec n2 ping -n -c1 -W1 -I fm0 {W.GW}", check=False)
    oc = finish(run_block(None, "cliw", "w_sw3"))
    LI.check("sw3-catches-a-second-mac", "SW3.one-mac FAIL" in oc, oc[-900:])
    LI.F.cmd_teardown(__import__("argparse").Namespace(state=STATE, no_systemd=True))
    for p in LI.PROCS:
        p.kill()
    return 1 if LI.bad else 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--run":
        sys.exit(driver(sys.argv[2], sys.argv[3]))
    sys.exit(main())
