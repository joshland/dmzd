#!/usr/bin/env python3
"""Give a rig node its static addresses (tests/rig/network.json). Stdlib only, run as root by rig-network.yml.

    netconf.py NODE [--temp-ens18 ADDR/PREFIX]
    netconf.py NODE --check          change nothing; exit 1 unless the files and addresses are as planned

Writes /etc/systemd/network/10-rig-<nic>.network (sorts before the installer's catch-all
20-ethernet.network, so it wins) for every NIC listed for NODE, reloads networkd and checks the result.
ens18 carries the runner, so the change is guarded:

  1. ens18, when its target address is not yet its own, is first checked for duplicates (arping -D);
     an address another host answers for aborts the run before anything changes. The isonet/isomesh
     addresses are not probed: those links are isolated and the plan gives every address once
     (arping on an idle isolated link hung a run, and tests/test_rig_netconf.py checks uniqueness);
  2. /etc/systemd/network is saved and a rollback timer (rig-netguard, 5 min) is armed;
  3. after the change the node must have the address and still reach the CI server;
     otherwise the saved files are restored at once;
  4. only then is the timer cancelled.

--temp-ens18 gives ens18 a different address (to break up an address swap between two hosts).
Prints `TEST N.<nic> <PASS|FAIL|ERROR|SKIP> detail`; exit 1 on any FAIL/ERROR.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NETDIR = "/etc/systemd/network"
STATE = "/var/lib/dmz-rig"
BACKUP = f"{STATE}/net-backup"
TIMER = "rig-netguard"
RUNNER_UNIT = "forgejo-runner.service"  # the runner service name on every rig node (inventory, run 10)
MTU = 1500          # owner, 2026-11-13: "Let's fix all MTU's for all nodes to 1500 max." (docs/ci/RIG-NETWORK.md, MTU)
CATCHALL_DROPIN = f"{NETDIR}/20-ethernet.network.d/10-rig-mtu.conf"   # NICs the plan does not list (DHCP/control, trunks) keep their installer file
MTU_LINK = f"{NETDIR}/10-rig-mtu.link"                                # udev-time default for every en* NIC (a dmzd-rendered .link that sets no MTU wins first)
results = []


def rec(tid, res, detail=""):
    results.append((tid, res))
    print(f"TEST {tid} {res} {detail}".rstrip(), flush=True)


def sh(cmd, timeout=60):
    """-> (rc, output); rc 124 on timeout. Never raises, never hangs (a hung step would hold the CI queue)."""
    try:
        cp = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s: {cmd}"
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


def render(nic, addr, net):
    """The .network file text for one NIC; ens18 also gets the gateway and DNS."""
    lines = ["# Written by tests/rig/netconf.py (docs/ci/TEST-PLAN.md). Static on purpose.",
             "[Match]", f"Name={nic}", "", "[Link]", f"MTUBytes={MTU}", "",
             "[Network]", "DHCP=no", "IPv6AcceptRA=no", f"Address={addr}"]
    if nic == "ens18":
        lines.append(f"Gateway={net['gateway']}")
        lines += [f"DNS={d}" for d in net["dns"]]
    else:
        lines.append("ConfigureWithoutCarrier=yes")
    return "\n".join(lines) + "\n"


def render_mtu_dropin():
    """Drop-in for the installer's catch-all 20-ethernet.network: an NIC without a planned address (DHCP control NIC, VLAN trunk) is capped too."""
    # RequiredForOnline=no (report-38): the catch-all runs DHCP on a NIC the plan does not list (ens21: nobody answers); systemd-networkd-wait-online waited its
    # 120 s for it on every boot and Kea, keepalived and the resolvers started that late (phase Z, run 690). The planned NICs stay required.
    return f"# Written by tests/rig/netconf.py (owner decision 2026-11-13: MTU 1500 max).\n[Link]\nMTUBytes={MTU}\nRequiredForOnline=no\n"


def render_mtu_link():
    """.link file: every en* NIC gets MTU 1500 when udev configures it (boot, hot-plug)."""
    return f"# Written by tests/rig/netconf.py (owner decision 2026-11-13: MTU 1500 max).\n[Match]\nOriginalName=en*\n\n[Link]\nMTUBytes={MTU}\n"


def mtu_files():
    return {CATCHALL_DROPIN: render_mtu_dropin(), MTU_LINK: render_mtu_link()}


def nic_mtu(nic):
    try:
        return int(open(f"/sys/class/net/{nic}/mtu").read())
    except (OSError, ValueError):
        return None


def en_nics():
    try:
        return sorted(n for n in os.listdir("/sys/class/net") if n.startswith("en"))
    except OSError:
        return []


def fix_live_mtu():
    """Idempotent: `ip link set mtu 1500` on every en* NIC above it. -> the NICs changed."""
    done = []
    for nic in en_nics():
        m = nic_mtu(nic)
        if m is not None and m > MTU and sh(["ip", "link", "set", "dev", nic, "mtu", str(MTU)])[0] == 0:
            done.append(nic)
    return done


RESOLVED_DROPIN = "/etc/systemd/resolved.conf.d/10-rig-dns.conf"


def render_resolved(net):
    """systemd-resolved drop-in: only the client net's own resolvers, and no public fallback.
    Without `FallbackDNS=` empty, resolved falls back to public resolvers while the link's DNS is not
    yet usable (a reboot), which breaks the split-horizon names the runner needs (seen on hostc)."""
    return ("# Written by tests/rig/netconf.py (docs/ci/TEST-PLAN.md 1.7).\n[Resolve]\n"
            f"DNS={' '.join(net['dns'])}\nFallbackDNS=\n")


def apply_resolved(net):
    """-> True if the drop-in changed (resolved was restarted)."""
    text = render_resolved(net)
    if os.path.exists(RESOLVED_DROPIN) and open(RESOLVED_DROPIN).read() == text:
        return False
    os.makedirs(os.path.dirname(RESOLVED_DROPIN), exist_ok=True)
    with open(RESOLVED_DROPIN, "w") as fh:
        fh.write(text)
    sh("systemctl restart systemd-resolved")
    return True


def current_addrs(nic):
    rc, out = sh(f"ip -j -4 addr show dev {nic}")
    try:
        return [f"{a['local']}/{a['prefixlen']}" for a in json.loads(out)[0]["addr_info"]]
    except (ValueError, IndexError, KeyError):
        return []


def reach_ci():
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    rc, out = sh(f"curl -sS -m 8 -o /dev/null -w '%{{http_code}}' https://{host}/")
    return rc == 0 and out[:1] in "23", out


def restore():
    if os.path.isdir(BACKUP):
        shutil.rmtree(NETDIR, ignore_errors=True)
        shutil.copytree(BACKUP, NETDIR, symlinks=True)
        sh("networkctl reload")
        for nic in sorted(os.listdir("/sys/class/net")):
            if nic.startswith("en"):
                sh(["networkctl", "reconfigure", nic])


def needs_runner_restart(todo, before18, in_job):
    """Only a NEW ens18 address drops the runner's connection to the CI server (run 9). A rewritten file with the address it already had
    (repair_base after an aborted run) or an MTU fix does not, and a restart from inside a job kills that job (run 813: the torture driver on hosta)."""
    if in_job or "ens18" not in todo:
        return False
    return todo["ens18"][0] not in before18


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("node")
    ap.add_argument("--temp-ens18")
    ap.add_argument("--check", action="store_true", help="verify only (used before a reboot)")
    ap.add_argument("--in-job", action="store_true",
                    help="called from inside a running job (suitelib repair_base): never schedule the runner restart, it would kill that job (run 813)")
    ap.add_argument("--spec", default=os.path.join(HERE, "network.json"))
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("netconf: must run as root", file=sys.stderr)
        return 2
    spec = json.load(open(a.spec))
    want = dict(spec["nodes"][a.node])
    if a.temp_ens18:
        want["ens18"] = a.temp_ens18
    net = spec["client_net"]
    print("current addresses:\n" + sh("ip -br -4 addr")[1], flush=True)
    todo = {}
    if a.check:
        for nic, addr in want.items():
            path = f"{NETDIR}/10-rig-{nic}.network"
            file_ok = os.path.exists(path) and open(path).read() == render(nic, addr, net)
            addr_ok = addr in current_addrs(nic)
            rec(f"K.{nic}", "PASS" if file_ok and addr_ok else "FAIL",
                f"{nic}: file {'ok' if file_ok else 'missing/different'}, address {addr} {'present' if addr_ok else 'absent'}")
        for path, text in mtu_files().items():
            ok = os.path.exists(path) and open(path).read() == text
            rec(f"K.mtufile.{os.path.basename(path)}", "PASS" if ok else "FAIL", f"{path} {'as planned' if ok else 'missing/different'}")
        high = {n: nic_mtu(n) for n in en_nics() if (nic_mtu(n) or 0) > MTU}
        rec("K.mtu", "PASS" if not high else "FAIL", f"every en* NIC at {MTU} or less" if not high else f"above {MTU}: {high}")
        dns_ok = os.path.exists(RESOLVED_DROPIN) and open(RESOLVED_DROPIN).read() == render_resolved(net)
        rec("K.dns", "PASS" if dns_ok else "FAIL", f"resolved drop-in {RESOLVED_DROPIN} {'as planned' if dns_ok else 'missing/different'}")
        if sh("systemctl is-enabled systemd-networkd")[1] != "enabled":
            rec("K.networkd", "FAIL", "systemd-networkd is not enabled: the addresses would not survive a reboot")
        return 1 if any(r == "FAIL" for _, r in results) else 0
    for nic, addr in want.items():
        path = f"{NETDIR}/10-rig-{nic}.network"
        text = render(nic, addr, net)
        same = os.path.exists(path) and open(path).read() == text and addr in current_addrs(nic)
        if same:
            rec(f"N0.{nic}", "SKIP", f"{addr} already configured")
        elif not os.path.exists(f"/sys/class/net/{nic}"):
            rec(f"N0.{nic}", "FAIL", "interface does not exist")
        else:
            todo[nic] = (addr, path, text)
    if any(r == "FAIL" for _, r in results):
        return 1
    before18 = current_addrs("ens18") if "ens18" in todo else []
    # 1. duplicate-address check before anything changes
    for nic, (addr, _, _) in todo.items():
        if nic != "ens18" or addr in current_addrs(nic):
            continue
        ip = addr.split("/")[0]
        rc, out = sh(["arping", "-D", "-I", nic, "-c", "3", "-w", "5", ip], timeout=20)
        rec(f"N1.{nic}", "PASS" if rc == 0 else "FAIL",
            f"{ip} is free on {nic}" if rc == 0 else f"{ip} is already answered by another host; this node has {current_addrs(nic)}: {out[-200:]}")
    if any(r == "FAIL" for _, r in results):
        print("aborting: nothing was changed", flush=True)
        return 1
    if apply_resolved(net):
        rec("N7", "PASS", f"resolved: DNS={' '.join(net['dns'])}, FallbackDNS= (none); resolved restarted")
    extras = {path: text for path, text in mtu_files().items()
              if not (os.path.exists(path) and open(path).read() == text)}
    live = [n for n in en_nics() if (nic_mtu(n) or 0) > MTU]
    if not todo and not extras and not live:
        rec("N9", "SKIP", f"MTU already {MTU} max on every en* NIC")
        return 0
    # 2. save and arm the timer
    shutil.rmtree(BACKUP, ignore_errors=True)
    os.makedirs(STATE, exist_ok=True)
    shutil.copytree(NETDIR, BACKUP, symlinks=True)
    guard = f"{STATE}/net-rollback.sh"
    open(guard, "w").write("#!/bin/sh\nexec >>%s/net-rollback.log 2>&1\necho \"== $(date -u +%%FT%%TZ) guard fired\"\n"
                           "rm -rf %s && cp -a %s %s\nnetworkctl reload\nfor n in /sys/class/net/en*; do networkctl reconfigure $(basename $n); done\n"
                           % (STATE, NETDIR, BACKUP, NETDIR))
    os.chmod(guard, 0o755)
    sh(f"systemctl stop {TIMER}.timer {TIMER}.service 2>/dev/null; systemctl reset-failed {TIMER}.service 2>/dev/null")
    rc, out = sh(["systemd-run", f"--unit={TIMER}", "--on-active=5m", guard])
    rec("N2", "PASS" if rc == 0 else "ERROR", f"rollback timer armed (5 min): {out[-80:]}")
    if rc:
        return 1
    # 3. write and reload
    for nic, (addr, path, text) in todo.items():
        with open(path, "w") as fh:
            fh.write(text)
    for path, text in extras.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
    sh("networkctl reload")
    for nic in todo:
        sh(["networkctl", "reconfigure", nic])
    fixed = fix_live_mtu()
    still = {n: nic_mtu(n) for n in en_nics() if (nic_mtu(n) or 0) > MTU}
    rec("N9", "PASS" if not still else "FAIL",
        f"MTU {MTU} max: files {sorted(os.path.basename(p) for p in extras) or 'unchanged'}, set live on {fixed or 'none'}"
        + (f"; still above: {still}" if still else ""))
    ok = False
    for _ in range(20):
        time.sleep(2)
        if all(addr in current_addrs(nic) for nic, (addr, _, _) in todo.items()):
            ok = True
            break
    for nic, (addr, _, _) in todo.items():
        rec(f"N3.{nic}", "PASS" if addr in current_addrs(nic) else "FAIL", f"{nic} has {current_addrs(nic)} (want {addr})")
    healthy = True
    touch18 = "ens18" in todo or "ens18" in live
    if touch18:
        for _ in range(5):
            healthy, out = reach_ci()
            if healthy:
                break
            time.sleep(3)
        rec("N4", "PASS" if healthy else "FAIL", f"CI server reachable after the change (http {out})")
        rc, out = sh(["ping", "-c", "2", "-W", "2", net["gateway"]])
        rec("N5", "PASS" if rc == 0 else "FAIL", f"gateway {net['gateway']} answers")
    if not ok or not healthy or any(r == "FAIL" for _, r in results):
        print("health check failed: restoring the saved network files", flush=True)
        restore()
        sh(f"systemctl stop {TIMER}.timer")
        return 1
    sh(f"systemctl stop {TIMER}.timer")
    rec("N6", "PASS", "rollback timer cancelled")
    if needs_runner_restart(todo, before18, a.in_job):
        # A new ens18 address drops the runner's connection to the CI server (run 9 never reported back). Restart it
        # from a transient timer, after this job has had time to finish: a direct restart would kill this very job.
        rc, out = sh(["systemd-run", "--unit=rig-runner-restart", "--on-active=20s", "systemctl", "restart", RUNNER_UNIT])
        rec("N8", "PASS" if rc == 0 else "FAIL", f"{RUNNER_UNIT} restart scheduled in 20 s: {out[-80:]}")
        if rc:
            return 1
    rc, out = sh("networkctl list --no-pager | grep -E 'ens' ")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
