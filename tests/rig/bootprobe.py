#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The boot probe of phase Z: runs ON the node, from early boot, and logs every milestone with its time since boot.

    bootprobe.py run CONFIG.json      poll the milestones until all are reached or `limit` seconds of uptime; one line each
    bootprobe.py kea-state            print Kea's HA state from the control socket (empty when unreadable)

It exists so that the numbers do not depend on the job that asked for the reboot: a reboot takes the runner and its log with it. The harness
(suite_r.py, arm) writes CONFIG.json and a persistent systemd unit `rig-boot-probe.service`, then reboots. After the boot this script writes, for every
milestone, (1) the journal line `logger -t rig-timing` (timingfmt.py: Loki keeps it), and (2) one JSON line to `out` for the verify job.
Times are SECONDS SINCE BOOT (CLOCK_MONOTONIC, /proc/uptime), so the gap while the node was down, and a clock that is set after the boot, do not matter.
A systemd unit's milestone is the exact `ActiveEnterTimestampMonotonic`; every other milestone is the uptime of the first poll that saw it (resolution:
the poll interval, 0.5 s). The probe's own start is the milestone `probe`: a probe that started late says so.
"""
import json
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import timingfmt  # noqa: E402

KEA_SOCKET = "/run/kea/kea4-ctrl-socket"


def uptime():
    with open("/proc/uptime") as fh:
        return float(fh.read().split()[0])


def unit_monotonic(show_text):
    """`systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic U` -> seconds since boot of the last activation, None when not active (or 0)."""
    props = dict(ln.split("=", 1) for ln in (show_text or "").splitlines() if "=" in ln)
    if props.get("ActiveState") != "active":
        return None
    try:
        us = int(props.get("ActiveEnterTimestampMonotonic", "0"))
    except ValueError:
        return None
    return us / 1e6 if us > 0 else None


def sh(cmd, timeout=8):
    try:
        cp = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return cp.returncode, (cp.stdout or "") + (cp.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, ""


def check_milestone(m, sh_=sh, uptime_=uptime):
    """-> seconds since boot at which the milestone is reached (as far as this poll can tell), or None."""
    if m["kind"] == "unit":
        rc, out = sh_(f"systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic {m['unit']}")
        return unit_monotonic(out)
    rc, _ = sh_(m["cmd"])
    return uptime_() if rc == 0 else None


def run(cfg, sh_=sh, uptime_=uptime, sleep=time.sleep, emit=timingfmt.emit):
    """Poll until every milestone has a time or the uptime passes cfg['limit']. Returns {name: seconds or None}."""
    out_path = cfg["out"]
    boot = timingfmt.boot_id()
    done = {}
    todo = list(cfg["milestones"])
    start = uptime_()

    def record(name, secs):
        done[name] = secs
        row = {"phase": cfg["phase"], "id": f"{cfg['case']}.{name}", "node": cfg["node"], "seconds": round(secs, 3), "milestone": name,
               "boot_id": boot, "run": cfg.get("run", "unknown"), "sha": cfg.get("sha", "unknown")}
        emit(cfg["phase"], row["id"], cfg["node"], secs, milestone=name, console=False, run=row["run"], sha=row["sha"], boot=boot)
        with open(out_path, "a") as fh:
            fh.write(json.dumps(row) + "\n")

    record("probe", start)
    while todo and uptime_() < cfg.get("limit", 600):
        for m in list(todo):
            secs = check_milestone(m, sh_, uptime_)
            if secs is not None:
                record(m["name"], secs)
                todo.remove(m)
        if todo:
            sleep(cfg.get("interval", 0.5))
    for m in todo:
        done[m["name"]] = None
    return done


def kea_state(path=KEA_SOCKET):
    """The local server's Kea HA state (hot-standby, waiting, syncing, communication-interrupted, partner-down, ...) from `status-get`, '' when unreadable."""
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(2)
        s.connect(path)
        s.sendall(b'{"command":"status-get"}')
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            try:
                json.loads(data)
                break
            except ValueError:
                continue
        doc = json.loads(data)
        doc = doc[0] if isinstance(doc, list) else doc
        return doc["arguments"]["high-availability"][0]["ha-servers"]["local"]["state"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return ""


def main(argv):
    if len(argv) >= 2 and argv[0] == "run":
        with open(argv[1]) as fh:
            cfg = json.load(fh)
        res = run(cfg)
        print(json.dumps(res))
        return 0
    if argv[:1] == ["kea-state"]:
        print(kea_state())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
