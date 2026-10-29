#!/usr/bin/env python3
"""rig-netheal: a self-healing timer for the rig's firewall nodes (hosta, hostb, hostc), installed by suitelib.DUT.prepare.

After rig run 106 the client-net gateway kept the nodes' rig addresses mapped to the shared WAN MAC (ARP flux) and never forgot it: the nodes
were unreachable from outside the client net and the runner stopped picking up jobs, through dead-man rollbacks and a reboot, until someone ran
`ip neigh flush dev ens18; arping -U ...; systemctl restart forgejo-runner` by hand. This does that by itself, every 2 minutes:

  1. CI reachable? (`curl -m 8 https://<CI host>/`). Failed twice in a row: flush ens18's neighbours and announce the node's own rig address
     (gratuitous ARP), so the gateway relearns the real MAC.
  2. CI reachable, but forgejo-runner logged >= 5 `failed to fetch task|deadline exceeded` lines in the last 5 minutes (it only logs them while
     it is idle polling): restart forgejo-runner, unless an ansible-playbook or a suite process is running.

It only flushes, announces and restarts the runner: no nft, no routes, no dead-man timer, so phase D (A8 cuts ens18 on purpose) and phase E
(reboots) are unaffected. Every action is logged with a timestamp to /var/lib/dmz-rig/netheal.log (Alloy ships /var/lib/dmz-rig/*.log to Loki).
It lives in /etc/systemd/system and /var/lib/dmz-rig, the timer is enabled, so it survives reboots and the rollback script leaves it alone.
"""
import os
import shlex

STATE = "/var/lib/dmz-rig"
SCRIPT = f"{STATE}/netheal.sh"
LOG = f"{STATE}/netheal.log"
UNIT_DIR = "/etc/systemd/system"
CI_HOST = "git.ashbyte.com"

# every path and the interface can be overridden by the environment: the unit tests and the namespace lab run this very script
SCRIPT_TEXT = """#!/bin/sh
# rig-netheal (tests/rig/netheal.py): flush and announce when CI is unreachable twice in a row; restart the idle runner when it cannot poll.
LOG="${{NETHEAL_LOG:-{log}}}"
FAIL="${{NETHEAL_FAIL:-/run/rig-netheal.fail}}"
NIC="${{NETHEAL_NIC:-ens18}}"
IP="${{NETHEAL_IP:-{ip}}}"
URL="${{NETHEAL_URL:-{url}}}"
log() {{ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) netheal: $*" >> "$LOG"; }}
mkdir -p "$(dirname "$LOG")" 2>/dev/null
if curl -sS -m 8 -o /dev/null "$URL" 2>/dev/null; then
    [ -f "$FAIL" ] && log "CI reachable again"
    rm -f "$FAIL"
    if pgrep -f 'ansible-playbook|rig/suite.py' >/dev/null 2>&1; then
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
Description=rig-netheal: relearn the node's MAC on the client net and keep the runner polling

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


def files(rigip, ci_host=None):
    """{path: (content, mode)} of everything installed on a node."""
    ci_host = ci_host or os.environ.get("RIG_CI_HOST", CI_HOST)
    return {SCRIPT: (SCRIPT_TEXT.format(log=LOG, ip=rigip, url=f"https://{ci_host}/"), 0o755),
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
