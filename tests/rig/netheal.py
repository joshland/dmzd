#!/usr/bin/env python3
"""rig-netheal: a self-healing timer for the rig's firewall nodes (hosta, hostb, hostc), installed by suitelib.DUT.prepare.

After rig run 106 the client-net gateway kept the nodes' rig addresses mapped to the shared WAN MAC (ARP flux) and never forgot it: the nodes
were unreachable from outside the client net and the runner stopped picking up jobs, through dead-man rollbacks and a reboot, until someone ran
`ip neigh flush dev ens18; arping -U ...; systemctl restart forgejo-runner` by hand. This does that by itself, every 2 minutes:

  1. CI reachable? (`curl -m 8 https://<CI host>/`). Failed twice in a row: flush ens18's neighbours and announce the node's own rig address
     (gratuitous ARP), so the gateway relearns the real MAC.
  2. CI reachable, but forgejo-runner logged >= 5 `failed to fetch task|deadline exceeded` lines in the last 5 minutes (it only logs them while
     it is idle polling): restart forgejo-runner, unless an ansible-playbook or a suite process is running.

  0. An IPv4 default route at all? (Before 1 and 2: without one CI is unreachable anyway.) None for GRACE seconds (default 600): add
     `default via <GW>` (the client-net gateway, 10.77.5.1), only if GW is on a connected network. Rig 1b lost its default route this way
     several times (last 2026-11-24, both nodes within four minutes, cause not in Loki) and each time needed the console.
     It never acts while somebody owns the network: the rig dead-man timer (rig-deadman.timer, phase D's A8 flushes the route on purpose and
     relies on it), dmzd's takeover window (dmz-takeover-rollback.timer), or a suite, flow or playbook process. It only adds a route when
     there is none: a default via another gateway (a DUT's ISP side, 10.77.2.1) is left alone. A restore is logged as `RESTORED`, so a run
     that needed it shows in Loki; the flows' own checks (T1.end.reachable, P2.reachable) run long before the grace ends, so a product
     defect that loses the route still fails its run.

It flushes, announces, restarts the runner and adds a missing default route after the grace: no nft, no route deletion, no dead-man timer,
so phase D (A8 cuts ens18 on purpose) and phase E (reboots) are unaffected. Every action is logged with a timestamp to /var/lib/dmz-rig/netheal.log (Alloy ships /var/lib/dmz-rig/*.log to Loki).
It lives in /etc/systemd/system and /var/lib/dmz-rig, the timer is enabled, so it survives reboots and the rollback script leaves it alone.
"""
import os
import shlex
import sys

STATE = "/var/lib/dmz-rig"
SCRIPT = f"{STATE}/netheal.sh"
LOG = f"{STATE}/netheal.log"
UNIT_DIR = "/etc/systemd/system"
CI_HOST = "git.ashbyte.com"
GATEWAY = "10.77.5.1"       # the client net's gateway (docs/ci/RIG-NETWORK.md)

# every path and the interface can be overridden by the environment: the unit tests and the namespace lab run this very script
SCRIPT_TEXT = """#!/bin/sh
# rig-netheal (tests/rig/netheal.py): put back a missing default route after a grace; flush and announce when CI is unreachable twice in a row;\n# restart the idle runner when it cannot poll.
LOG="${{NETHEAL_LOG:-{log}}}"
FAIL="${{NETHEAL_FAIL:-/run/rig-netheal.fail}}"
NIC="${{NETHEAL_NIC:-ens18}}"
IP="${{NETHEAL_IP:-{ip}}}"
URL="${{NETHEAL_URL:-{url}}}"
GW="${{NETHEAL_GW:-{gw}}}"
GRACE="${{NETHEAL_GRACE:-600}}"
NOGW="${{NETHEAL_NOGW:-/run/rig-netheal.nogw}}"
BUSY='ansible-playbook|rig/suite.py|rig/[a-z_]*_flow.py'
log() {{ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) netheal: $*" >> "$LOG"; }}
mkdir -p "$(dirname "$LOG")" 2>/dev/null
# 0. a missing IPv4 default route, put back after GRACE seconds when nobody owns the network
if [ -n "$(ip -4 route show default 2>/dev/null)" ]; then
    if [ -f "$NOGW" ]; then log "IPv4 default route back by itself"; rm -f "$NOGW"; fi
elif systemctl is-active --quiet rig-deadman.timer dmz-takeover-rollback.timer 2>/dev/null || pgrep -f "$BUSY" >/dev/null 2>&1; then
    rm -f "$NOGW"
else
    now=$(date +%s)
    if [ ! -f "$NOGW" ]; then
        echo "$now" > "$NOGW"
        log "no IPv4 default route: adding default via $GW in ${{GRACE}}s unless it comes back"
    else
        since=$(cat "$NOGW" 2>/dev/null); since=${{since:-$now}}
        if [ $((now - since)) -ge "$GRACE" ]; then
            if ip -4 route get "$GW" 2>/dev/null | grep -q " dev " && ! ip -4 route get "$GW" 2>/dev/null | grep -q " via "; then
                if ip -4 route add default via "$GW"; then
                    log "RESTORED: no IPv4 default route for $((now - since))s, added default via $GW"
                    rm -f "$NOGW"
                else
                    log "no IPv4 default route for $((now - since))s; adding default via $GW failed (trying again in ${{GRACE}}s)"
                    echo "$now" > "$NOGW"
                fi
            else
                log "no IPv4 default route for $((now - since))s and $GW is not on a connected network: nothing added (trying again in ${{GRACE}}s)"
                echo "$now" > "$NOGW"
            fi
        fi
    fi
fi
if curl -sS -m 8 -o /dev/null "$URL" 2>/dev/null; then
    [ -f "$FAIL" ] && log "CI reachable again"
    rm -f "$FAIL"
    if pgrep -f "$BUSY" >/dev/null 2>&1; then
        exit 0
    fi
    n=$(journalctl -u forgejo-runner --since -5min --no-pager 2>/dev/null | grep -Ec 'failed to fetch task|deadline exceeded')
    if [ "${{n:-0}}" -ge 5 ]; then
        log "CI reachable but the runner logged $n polling errors in 5 min: restarting forgejo-runner"
        systemctl restart forgejo-runner
    fi
else
    if [ -f "$FAIL" ]; then
        log "CI ($URL) unreachable twice in a row: flushing neighbours on $NIC and announcing $IP"
        ip neigh flush dev "$NIC"
        arping -U -c 3 -I "$NIC" "$IP" >/dev/null 2>&1
        rm -f "$FAIL"
    else
        touch "$FAIL"
        log "CI ($URL) unreachable once (acting if the next run fails too)"
    fi
fi
exit 0
"""

SERVICE_TEXT = """[Unit]
Description=rig-netheal: keep a default route, relearn the node's MAC on the client net and keep the runner polling

[Service]
Type=oneshot
ExecStart=/bin/sh {script}
"""

TIMER_TEXT = """[Unit]
Description=rig-netheal every 2 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=10s

[Install]
WantedBy=timers.target
"""


def files(rigip, ci_host=None, gw=None):
    """{path: (content, mode)} of everything installed on a node."""
    ci_host = ci_host or os.environ.get("RIG_CI_HOST", CI_HOST)
    gw = gw or os.environ.get("RIG_GATEWAY", GATEWAY)
    return {SCRIPT: (SCRIPT_TEXT.format(log=LOG, ip=rigip, gw=gw, url=f"https://{ci_host}/"), 0o755),
            f"{UNIT_DIR}/rig-netheal.service": (SERVICE_TEXT.format(script=shlex.quote(SCRIPT)), 0o644),
            f"{UNIT_DIR}/rig-netheal.timer": (TIMER_TEXT, 0o644)}


def install(rigip, sh, ci_host=None):
    """Idempotent: write the files, reload systemd and enable the timer only if something changed or the timer is not active. `sh` is suitelib.sh."""
    changed = False
    os.makedirs(STATE, exist_ok=True)
    for path, (text, mode) in files(rigip, ci_host).items():
        try:
            with open(path) as fh:
                same = fh.read() == text
        except OSError:
            same = False
        if not same:
            with open(path, "w") as fh:
                fh.write(text)
            changed = True
        os.chmod(path, mode)
    if changed:
        sh("systemctl daemon-reload")
    if changed or sh("systemctl is-enabled rig-netheal.timer")[1].strip() != "enabled" or sh("systemctl is-active rig-netheal.timer")[1].strip() != "active":
        sh("systemctl enable --now rig-netheal.timer")
    return changed


def _local_sh(cmd, *a, **k):
    import subprocess
    cp = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return cp.returncode, cp.stdout


def main(argv):
    """`netheal.py install [NIC]`, as root on a node: install or update the timer, with the node's own address taken from NIC (ens18).
    The rig 1b workflows call it first, so their nodes heal themselves like rig 1's and rig 2's (which get it from suitelib.DUT.prepare)."""
    import json
    if len(argv) < 2 or argv[1] != "install":
        print(main.__doc__)
        return 2
    if os.geteuid() != 0:
        print("netheal: must run as root", file=sys.stderr)
        return 2
    nic = argv[2] if len(argv) > 2 else "ens18"
    rc, out = _local_sh(f"ip -j -4 addr show dev {shlex.quote(nic)}")
    addrs = [a["local"] for i in (json.loads(out or "[]") if rc == 0 else []) for a in i.get("addr_info", [])]
    if not addrs:
        print(f"netheal: {nic} has no IPv4 address; not installed", file=sys.stderr)
        return 1
    changed = install(addrs[0], _local_sh)
    print(f"rig-netheal {'installed or updated' if changed else 'already current'} ({nic} {addrs[0]})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
