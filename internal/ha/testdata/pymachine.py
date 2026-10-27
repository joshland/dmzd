# SPDX-License-Identifier: GPL-2.0-only
# Drives the formula's dmz/haguard.py Machine with a scripted event sequence (read from stdin as JSON) and prints one JSON record per step,
# so internal/ha/diff_test.go can compare the Go port step by step. Usage: pymachine.py <formula checkout>
import base64
import hashlib
import json
import sys
import time

sys.path.insert(0, sys.argv[1])
from dmz import haguard  # noqa: E402

doc = json.load(sys.stdin)
out = []


def mach(s, t0):
    return haguard.Machine(t0, s["role"], witness=s["witness"], mode=s["mode"], delay=s["delay"], window=s["window"] or None,
                           max_takebacks=s["max"], period=s["period"], local=time.gmtime)


for seq in doc["sequences"]:
    m = mach(seq["settings"], float(seq["t0"]))
    recs = []
    for st in seq["steps"]:
        t, op = float(st["t"]), st["op"]
        res = None
        if op == "step":
            o = st["obs"]
            m.step(t, haguard.Obs(peer=o["peer"], ha_ping=o["ha_ping"], lan_ping=o["lan_ping"], witness_ping=o["witness_ping"],
                                  vrrp=o["vrrp"], ct_done=o["ct_done"], lease_done=o["lease_done"], kea=o["kea"]))
        elif op == "takeback_cmd":
            res = list(m.takeback_cmd(t))
        elif op == "release":
            res = list(m.on_release_request(t))
        elif op == "reset":
            m.reset()
        elif op == "stop":
            m.stopping = True
        elif op == "reconfigure":
            s = st["settings"]
            res = m.reconfigure(s["role"], s["witness"], s["mode"], s["delay"], s["window"] or None, s["max"], s["period"])
        recs.append({"status": json.dumps(m.status(t)), "dump": json.dumps(m.dump()), "hold": m.hold, "phase": m.phase, "reason": m.reason,
                     "want": list(m.want), "events": list(m.events), "res": res})
        m.events.clear()
    out.append(recs)

sigs = []
for s in doc["sigs"]:
    key, body = s["key"].encode(), base64.b64decode(s["body"])
    rq = haguard.sign_request(key, s["method"], s["path"], body, s["ts"])
    sigs.append({"req": rq, "resp": haguard.sign_response(key, s["status"], body, s["ts"], rq)})
json.dump({"sequences": out, "sigs": sigs}, sys.stdout)
