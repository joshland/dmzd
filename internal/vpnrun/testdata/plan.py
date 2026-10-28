# SPDX-License-Identifier: GPL-2.0-only
"""Differential helper of vpnrun_test.go: runs the formula's dmz/vpnrun.py with a canned `run` and prints the commands, logs and wg files as JSON.

  plan.py FORMULA STATE_DIR TMPDIR ACTION NS SCENARIO     (SCENARIO: fresh | converged)
"""
import json
import os
import sys

formula, state_dir, tmp, action, ns, scenario = sys.argv[1:7]
sys.path.insert(0, formula)
from dmz import vpnrun  # noqa: E402


class CP:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


cmds, logs, confs = [], [], []
st = vpnrun.load_state(state_dir, ns)
names = [t["name"] for t in st["tunnels"]]


def run(cmd, input=None, check=True):
    cmds.append(list(cmd))
    have = scenario == "converged"
    if cmd[:4] == ["ip", "-j", "netns", "list"]:
        return CP(0, json.dumps([{"name": ns}]) if have else "[]")
    if cmd[-3:-1] == ["link", "show"] and "-j" not in cmd:
        return CP(0 if have else 1)
    if "-j" in cmd and "wireguard" in cmd:
        return CP(0, json.dumps([{"ifname": n} for n in names + ["stale0"]]) if have else "[]")
    if "route" in cmd and "show" in cmd:
        return CP(0, json.dumps([{"dst": "default"}, {"dst": "192.0.2.0/24"}]) if have else "[]")
    if "syncconf" in cmd:
        confs.append(open(cmd[-1]).read())
        cmds[-1][-1] = "<WGCONF>"
    return CP()


rt = vpnrun.Runtime(st, run=run, log=logs.append, tmpdir=tmp)
getattr(rt, action)()
json.dump({"cmds": cmds, "logs": logs, "confs": confs}, sys.stdout)
