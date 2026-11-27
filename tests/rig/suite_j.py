#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase J: dmzd-webbs on two real machines (rig-suite.yml, `phases: J`; ids `J.<id>`). WRITTEN, FIRST RUN PENDING.

docs/dev/NEXT-RELEASE.md section 6 item 6 lists what the webbs pair mode, the network form and IPv6 still lack: a run between two machines over IPv6 link-local, the wrong codes on a
real link, the paired save on each machine, the file that lands on the second machine. The owner (2026-11-17): "We will need to test the webbs interface now that it does more. It
has a nice setup for bootstrapping nodes." The browser is not part of this phase (a script drives the same pages; the page script `form.js` has its own local browser test).

    hosta   the driver: its page pairs with hostb and sets up both nodes in one post
    hostb   the peer: a second dmzd-webbs on the same link, started first, restarted once
    cliw    the coordinator

Both run `dmzd-webbs --listen <management address>:8444 --network --pair ens19 --out <dir>` as a regular user (it refuses root and asks sudo for the install itself); the nodes are
not configured for the test: the drafts go to a folder and are validated with the core validator (`dmzctl validate`), nothing is applied.

    J1  both programs start; the console prints a login code, a pairing code and the certificate fingerprint (the same one the HTTPS listener presents), and the pairing channel is up
    J2  the page logs in with the one-time code (a second login with it is refused) and a search on the link finds the other node, by its announced name and fingerprint
    J3  R-WEB-20: three wrong codes are refused and counted, the right code is then refused too (the lock-out), and the peer's program keeps running
    J4  the peer is restarted (a new code), the right code pairs, the page shows both nodes
    J5  one post of the paired form drafts both nodes (opposite roles, each its own addresses, the other's address as its peer) and Save both writes this node's file and the peer's
    J6  each node validates its own file with `dmzctl validate`, and the two files agree (host names, roles, addresses)
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time

import rigprofile
import suitelib as L
import webbsclient as WC
from suitelib import Block

PARTNERS = {"hosta": "hostb", "hostb": "hosta"}
WEBUSER = "rigweb"
OUT = "/tmp/rigweb-out"
PORT = 8444
PAIR_IF = "ens19"
STATE_FILE = f"{L.STATE}/webbs"
NAMES = {"hosta": "fw1", "hostb": "fw2"}


def kv_put(ctx, key, value):
    import suite_w as W
    W.kv_put(ctx, key, value)


def kv_get(ctx, key, timeout):
    import suite_w as W
    return W.kv_get(ctx, key, timeout)


class Proc:
    """A dmzd-webbs running as WEBUSER, its console collected."""

    def __init__(self, node):
        self.node, self.text, self.p = node, "", None
        self.addr = L.ip_of(node)

    def start(self):
        os.makedirs(OUT, exist_ok=True)
        shutil.chown(OUT, WEBUSER, WEBUSER)
        argv = ["setpriv", f"--reuid={WEBUSER}", f"--regid={WEBUSER}", "--init-groups", "env", f"HOME=/home/{WEBUSER}", "/usr/bin/dmzd-webbs",
                "--listen", f"{self.addr}:{PORT}", "--network", "--pair", PAIR_IF, "--out", OUT]
        self.text = ""
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for ln in self.p.stdout:
            self.text += ln
            print(f"[webbs {self.node}] {ln.rstrip()}", flush=True)

    def codes(self, wait=20):
        end = time.time() + wait
        while time.time() < end:
            c = WC.console_codes(self.text)
            if {"login", "pair", "fingerprint"} <= set(c):
                return c
            time.sleep(0.5)
        return WC.console_codes(self.text)

    def alive(self):
        return self.p is not None and self.p.poll() is None

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
        self.p = None


def mac_of(nic):
    with open(f"/sys/class/net/{nic}/address") as fh:
        return fh.read().strip()


def paired_post(peer_name, my_mac, peer_mac):
    """The values of the paired form (what pairedDefaults and pairedPost of internal/webbs do): one network plan, each node's host parts and NICs."""
    v = {"topology": "vip-ha", "role": "primary", "wan_name": "wan0", "lan_name": "lan0", "ha_name": "ha0", "vrid": "10", "dhcp": "on", "lan_dns": "on",
         "wan_mode": "static", "v6_mode": "off", "wan_v6_mode": "slaac", "lan_base": "10.10.0.0/24", "ha_base": "192.168.255.0/30", "dhcp_from_host": "100",
         "dhcp_to_host": "199", "vip_lan_host": "254", "vip_wan_host": "3", "lan_address_host": "2", "p_lan_address_host": "3", "ha_address_host": "1",
         "p_ha_address_host": "2", "wan_address_host": "2", "p_wan_address_host": "4", "lan_v6_address_host": "2", "p_lan_v6_address_host": "3", "vip_lan6_host": "1",
         "hostname": NAMES["hosta"], "p_hostname": NAMES["hostb"], "wan_base": "203.0.113.0/29", "wan_gateway": "203.0.113.1"}
    for k, mac in (("wan", my_mac["wan"]), ("lan", my_mac["lan"]), ("ha", my_mac["ha"])):
        v[f"{k}_mac"] = mac
    for k, mac in (("wan", peer_mac["wan"]), ("lan", peer_mac["lan"]), ("ha", peer_mac["ha"])):
        v[f"p_{k}_mac"] = mac
    return v


def macs():
    return {"wan": mac_of("ens18"), "lan": mac_of("ens19"), "ha": mac_of("ens20")}


# ------------------------------------------------------------------ blocks
def setup(ctx):
    t = ctx.t
    rc, out = L.sh(f"id {WEBUSER} >/dev/null 2>&1 || useradd -m {WEBUSER}")
    t.rec("J.user", "PASS" if rc == 0 else "FAIL", f"a regular user {WEBUSER} (dmzd-webbs refuses root): {out[-80:]}")
    rc, out = L.sh("test -x /usr/bin/dmzd-webbs && /usr/bin/dmzd-webbs --version")
    t.rec("J.binary", "PASS" if rc == 0 else "FAIL", f"dmzd-webbs is installed: {out.strip()[-80:]}")
    if rc:
        ctx.broken = True
        return
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.rmtree(f"/home/{WEBUSER}/.local", ignore_errors=True)      # a fresh state folder: a new certificate, new codes
    ctx.data["web"] = w = Proc(ctx.node)
    w.start()
    c = w.codes()
    ok = {"login", "pair", "fingerprint"} <= set(c) and WC.listening(w.text) == f"{w.addr}:{PORT}"
    t.rec("J1.start", "PASS" if ok else "FAIL", f"{ctx.node}: listening on {WC.listening(w.text) or '?'}, codes printed: {sorted(c)}")
    if not ok:
        ctx.broken = True
        return
    web = WC.Web(w.addr, PORT)
    try:
        fp = web.fingerprint()
    except OSError as ex:
        fp = f"error {ex}"
    t.rec("J1.fingerprint", "PASS" if fp == c["fingerprint"] else "FAIL", f"the listener presents the fingerprint the console printed: {fp[:16]} / {c['fingerprint'][:16]}")
    t.rec("J1.pairing", "PASS" if "pairing: " not in w.text or "pairing code" in w.text else "FAIL", "the pairing channel is up (a pairing code is printed)")
    ctx.data["codes"], ctx.data["fp"] = c, c["fingerprint"]
    kv_put(ctx, f"j.pair.{ctx.node}", c["pair"])
    kv_put(ctx, f"j.fp.{ctx.node}", c["fingerprint"])
    kv_put(ctx, f"j.macs.{ctx.node}", json.dumps(macs()))


def d_login_search(ctx):
    t = ctx.t
    if ctx.node != "hosta":
        return
    w, c = ctx.data["web"], ctx.data["codes"]
    web = ctx.data["http"] = WC.Web(w.addr, PORT)
    t.rec("J2.login", "PASS" if web.login(c["login"]) else "FAIL", "the one-time code logs in (303 and a cookie)")
    again = WC.Web(w.addr, PORT)
    t.rec("J2.code-once", "PASS" if not again.login(c["login"]) else "FAIL", "the same code is refused the second time")
    peer_fp = kv_get(ctx, "j.fp.hostb", 60)
    r = web.post("/pair/search", {})
    found = r.status == 200 and ("hostb" in r.body or bool(peer_fp and peer_fp[:12] in r.body))     # the announced name is the node's host name, which carries "hostb"
    t.rec("J2.search", "PASS" if found else "FAIL",
          f"a search on {PAIR_IF} finds the other node (status {r.status}): {re.sub('<[^>]+>', ' ', r.body)[:200]!r}")
    ctx.data["search_body"] = r.body


CODE_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"      # internal/webbs/server.go codeAlphabet: no 0, 1, l, o


def wrong_codes(right, n=3):
    """Well-formed codes that are not the peer's (R-WEB-20 counts them). "wrong0xx" was not code-shaped: since R-WEB-29 the typing node refuses such a code
    without sending it, so the peer counted nothing and the right code still paired (run 917)."""
    out, i = [], 0
    while len(out) < n:
        c = CODE_ALPHABET[(7 * i) % 32] * 4 + "zz" + CODE_ALPHABET[(3 * i + 5) % 32] * 2
        i += 1
        if c != (right or "") and c not in out:
            out.append(c)
    return out


def d_wrong_codes(ctx):
    t = ctx.t
    if ctx.node != "hosta":
        return
    web = ctx.data["http"]
    right = kv_get(ctx, "j.pair.hostb", 30)
    bad = []
    for code in wrong_codes(right):
        r = web.post("/pair/connect", {"peer": "0", "code": code})
        bad.append((r.status, r.location))
    t.rec("J3.wrong", "PASS" if all(s == 200 and not loc for s, loc in bad) else "FAIL", f"three wrong codes are refused with the page again: {bad}")
    r = web.post("/pair/connect", {"peer": "0", "code": right})
    locked = r.status == 200 and not r.location
    t.rec("J3.lockout", "PASS" if locked else "FAIL", f"after three wrong codes the right one is refused too (status {r.status}, {re.sub('<[^>]+>', ' ', r.body)[:160]!r})")
    kv_put(ctx, "j.wrong.done", "1")


def d_restart_peer(ctx):
    t = ctx.t
    if ctx.node == "hostb":
        kv_get(ctx, "j.wrong.done", 120)
        w = ctx.data["web"]
        alive = w.alive()
        t.rec("J3.alive", "PASS" if alive else "FAIL", "the peer's program kept running through the wrong codes (R-WEB-20)")
        w.stop()
        w.start()
        c = w.codes()
        ok = {"login", "pair"} <= set(c)
        t.rec("J4.restart", "PASS" if ok else "FAIL", f"the peer restarted with a new pairing code: {sorted(c)}")
        ctx.data["codes"] = c
        kv_put(ctx, "j.pair2.hostb", c.get("pair", ""))
        kv_put(ctx, "j.fp2.hostb", c.get("fingerprint", ""))


def d_pair_and_save(ctx):
    t = ctx.t
    if ctx.node != "hosta":
        return
    web, w = ctx.data["http"], ctx.data["web"]
    code = kv_get(ctx, "j.pair2.hostb", 120)
    peer_macs = json.loads(kv_get(ctx, "j.macs.hostb", 30) or "{}")
    r = web.post("/pair/search", {})
    r = web.post("/pair/connect", {"peer": "0", "code": code})
    t.rec("J4.pair", "PASS" if r.status in (302, 303) else "FAIL", f"the right code pairs (status {r.status}, location {r.location!r})")
    if r.status not in (302, 303):
        return
    page = web.get("/")
    t.rec("J4.view", "PASS" if page.status == 200 and 'name="p_hostname"' in page.body else "FAIL", "the form shows both nodes (the peer's column is there)")
    post = paired_post(NAMES["hostb"], macs(), peer_macs)
    d = web.post("/draft", post)
    ok = d.status == 200 and "Save both" in d.body and "Not valid yet" not in d.body
    t.rec("J5.draft", "PASS" if ok else "FAIL", f"one post drafts both nodes and validates ({d.status}): {re.sub('<[^>]+>', ' ', d.body)[:240]!r}" if not ok else "one post drafts both nodes; Save both is offered")
    if not ok:
        return
    s = web.post("/save", post)
    t.rec("J5.save", "PASS" if s.status in (200, 302, 303) and "error" not in s.body.lower()[:400] else "FAIL",
          f"Save both ({s.status}): {re.sub('<[^>]+>', ' ', s.body)[:240]!r}")
    kv_put(ctx, "j.saved", "1")


def d_verify(ctx):
    t = ctx.t
    kv_get(ctx, "j.saved", 120)
    time.sleep(2)
    path = os.path.join(OUT, "gateway.yml")
    t.rec("J6.file", "PASS" if os.path.exists(path) else "FAIL", f"{ctx.node}: {path} was written ({'by this node' if ctx.node == 'hosta' else 'sent by the driver and saved by this node'})")
    if not os.path.exists(path):
        return
    text = open(path).read()
    t.rec("J6.mode", "PASS", f"info: {path} has mode {oct(os.stat(path).st_mode & 0o777)}")
    want_role = "primary" if ctx.node == "hosta" else "secondary"
    t.rec("J6.role", "PASS" if f"role: {want_role}" in text and f"hostname: {NAMES[ctx.node]}" in text else "FAIL",
          f"{ctx.node}'s file has hostname {NAMES[ctx.node]} and role {want_role}")
    other = {"hosta": "192.168.255.2", "hostb": "192.168.255.1"}[ctx.node]
    t.rec("J6.peer", "PASS" if f"peer: {other}" in text else "FAIL", f"the other node's HA address {other} is this node's peer")
    rc, vout = L.sh(f"dmzctl validate {path}")
    t.rec("J6.validate", "PASS" if rc == 0 else "FAIL", f"dmzctl validate: {vout.strip()[-160:]}")
    kv_put(ctx, f"j.file.{ctx.node}", text)
    other_node = PARTNERS[ctx.node]
    theirs = kv_get(ctx, f"j.file.{other_node}", 60) or ""
    mine_vip = re.findall(r"vip:\s*\n\s*lan:\s*(\S+)", text)
    their_vip = re.findall(r"vip:\s*\n\s*lan:\s*(\S+)", theirs)
    t.rec("J6.shared", "PASS" if mine_vip and mine_vip == their_vip else "FAIL", f"both files carry the same LAN VIP: {mine_vip} / {their_vip}")


def blocks():
    return [Block("setup", {"hosta": setup, "hostb": setup}, timeout=300),
            Block("login-search", {"hosta": d_login_search, "hostb": lambda ctx: None}, timeout=300),
            Block("wrong-codes", {"hosta": d_wrong_codes, "hostb": lambda ctx: None}, timeout=300),
            Block("restart-peer", {"hosta": lambda ctx: None, "hostb": d_restart_peer}, timeout=300),
            Block("pair-save", {"hosta": d_pair_and_save, "hostb": lambda ctx: None}, timeout=400),
            Block("verify", {"hosta": d_verify, "hostb": d_verify}, timeout=300)]


def cleanup(node, t):
    L.sh("pkill -x dmzd-webbs 2>/dev/null; true")
    shutil.rmtree(OUT, ignore_errors=True)
    L.sh(f"userdel -r {WEBUSER} 2>/dev/null; true")
    t.rec("J.cleanup", "PASS", f"{node}: dmzd-webbs stopped, the drafts and the user {WEBUSER} removed")
    return t.done()
