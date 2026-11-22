#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Runs in a guest as an ordinary user: drives `dmz-mcp` over stdio (JSON-RPC, MCP) the way an assistant would, and prints one JSON line per step.
    mcp_drive.py CONFIG_FILE      CONFIG_FILE is the gateway.yml text to plan (the change); prints {"step":..., "ok":..., "text":...}
"""
import json
import re
import subprocess
import sys

p = subprocess.Popen(["dmz-mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
n = 0


def call(method, params=None, notify=False):
    global n
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if not notify:
        n += 1
        msg["id"] = n
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    if notify:
        return None
    while True:
        line = p.stdout.readline()
        if not line:
            return {"error": {"message": "dmz-mcp closed: " + p.stderr.read()[-400:]}}
        r = json.loads(line)
        if r.get("id") == n:
            return r


def tool(name, args=None):
    r = call("tools/call", {"name": name, "arguments": args or {}})
    if "error" in r:
        return False, json.dumps(r["error"])
    res = r.get("result", {})
    text = "".join(c.get("text", "") for c in res.get("content", []))
    return not res.get("isError", False), text


def out(step, ok, text):
    print(json.dumps({"step": step, "ok": ok, "text": text[-600:]}), flush=True)


r = call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "dmzvm", "version": "1"}})
out("initialize", "result" in r, json.dumps(r)[-300:])
call("notifications/initialized", notify=True)
r = call("tools/list", {})
names = sorted(t["name"] for t in r.get("result", {}).get("tools", []))
out("tools", "dmz_apply" in names and "dmz_plan" in names, " ".join(names))
out("status", *tool("dmz_status"))
cfg = open(sys.argv[1]).read()
out("validate", *tool("dmz_validate", {"config": cfg}))
ok, text = tool("dmz_plan", {"config": cfg})
out("plan", ok, text)
m = re.search(r'"plan_hash"\s*:\s*"([0-9a-f]+)"', text) or re.search(r"plan_hash[^0-9a-f]+([0-9a-f]{16,})", text)
ok, text = tool("dmz_apply", {"plan_hash": m.group(1) if m else "none"})
out("apply", ok, text)
out("confirm", *tool("dmz_confirm"))
p.stdin.close()
p.wait(timeout=30)
