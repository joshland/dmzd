#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Phase I: the features of dmzd 2.0.x that so far have only unit, netns or local-bed (tests/vm V20, V22) evidence, proven on the real rigs
(rig-suite.yml `phases: I`, rig-sa-suite.yml `phases: I`). WRITTEN, FIRST RUN PENDING. Ids are `I<n>.<name>`; each check names its requirement and, where one
exists, its alert id. Every verdict is read from the nodes' real state (nft, conntrack, files, daemons, sockets), never from a log line the suite wrote itself.

Fixture (as phases K and N; blocks are barriers, every node walks the whole list):
  rig-suite.yml (main rig):   hosta + hostb = the vip-ha pair (rigcfg.i_pair), cli1 the LAN client (192.168.17.50), cliw the coordinator and the WAN side
  rig-sa-suite.yml (sa rig):  the shared-ha pair behind the fake ISP (phase W's sw0/fixture/sw1 blocks, manual takeback), the same roles
  The baseline config is `rigcfg.i_pair`: the pair, schema 2, and the `api` service on the LAN. Every block that changes the config restores the baseline.

    I1  NAT-leak guard (R-NAT-8, R-NAT-9, R-NAT-10, AL-NAT-1): chain `nat_guard` and the counter `nat_leak` are loaded; a conntrack entry without NAT (put in with
        `conntrack -I`, as conntrackd's commit does) is dropped and counted, never seen on the WAN device; `dmzctl conn nat-heal --check` lists it, the doctor says AL-NAT-1,
        `nat-heal` deletes it and the flow is NATed again; multicast, broadcast and link-local never count and are never selected; after a failover and a takeback the counter
        does not rise for real traffic and no entry without NAT is left (both shapes); a shared-ha standby selects nothing (it has no WAN device)
    I2  Pair CA (R-API-18..22, AL-API-1): both nodes hold the same CA in /etc/dmz/ha (the rig makes it with openssl: the maker, `ha peer setup`, needs ssh between the nodes and
        is proven by bed V20), `dmzd serve` issues each node's API certificate from it with the node's own, shared and HA-link addresses and its host name, never a WAN address;
        a client on the LAN verifies both nodes and the VIP against the CA file and refuses without it; the expiry is reported; (vip pair) the peer sync is accepted through the CA
        although the pin is wrong (R-API-21)
    I3  DHCP sent to the VIP (R-DHCP-15, AL-DHCP-1): a unicast to the LAN VIP from port 68 is counted and its sender listed on the node that holds the VIP, nothing counts on
        the other; broadcast DHCP and a unicast to a node's own address never count; the counting rules have no verdict; the doctor lists a client and raises AL-DHCP-1 for a relay
    I4  `ha sync push` (R-CLI-87, R-API-23, R-AI-10; vip pair only): the admin overlay and admin.peer by hand (as N11), a local change on the primary shows as drift in `dmz_sync_status`
        (dmz-mcp), `dmzctl ha sync push` makes the standby's shared sections match, a second push has nothing to do, a push from the standby warns, and a plan-scope token made on the
        primary works on both nodes (replicated, R-API-23)
    I5  `firewall.local_ports` (R-FW-41): an extra tcp port in the input chain on the LAN interfaces only; a LAN client reaches a listener on it, a WAN-side probe does not; removed, it is gone
    I6  LLDP (R-LINK-11..15): `lldp: {enabled, advertise}` writes LLDP=yes and EmitLLDP=nearest-bridge into the LAN and HA-link .network files and EmitLLDP into no WAN file, frames leave the
        LAN port and never the WAN port, `networkctl lldp` and `dmzctl status lldp` run; a neighbour is judged only if the fabric forwards LLDP, else SKIP with the reason; (vip pair) the
        WAN's own `advertise: true` gives the doctor warning `lldp.wan` (AL-LINK-1) and the WAN emits, and removing it undoes both

Block ids: gate0 sw0 fixture apply sw1 haup clients settle i1-guard i1-client i1-leak i1-mcast i1-standby i1-fo i1-back i1-back-check i1-end i3-before i3-send i3-client i3-relay-send
i3-relay i3-clean i5-on i5-probe i5-off i5-probe-off i6-lan i6-wan i2-ca i2-serve i2-vip i2-curl i2-end i4-skip i4-iface i4-token i4-link i4-baseline i4-change i4-drift i4-push i4-standby
i4-verify i4-token-common i4-end final.
`only I: i1-guard i1-leak` (tests/rig/SUITE) restricts a run, after the setup blocks. Local rehearsal without a rig: tests/test_rig_suite.py (PhaseI).
"""
import contextlib
import json
import os
import re
import subprocess
import sys
import time

import ispfix
import rigcfg
import rigprofile
import suite_b as B
import suite_n as N
import suite_w as W
import suitelib as L
from suitelib import Block

PARTNERS = {"hosta": "cli1", "hostb": "cli1", "cli1": "hosta"}
NS = L.NETNS
SA = rigprofile.PROFILE == "sa"
VIP = N.LAN                                            # the LAN VIP, 192.168.17.1
REAL = N.REAL                                          # the nodes' own LAN addresses
CLIENT = N.RES                                         # cli1's reserved address
I_DIR = f"{L.STATE}/i"
SRC_PORT, DST_PORT = 51820, 9200                       # the keepalive of I1 (a WireGuard-like fixed source port, as bed V22)
KA_UNIT = "rig-i1-keepalive"
LISTEN_UNIT, VIP_UNIT = "rig-i5-listen", "rig-i2-vip"
PORT = rigcfg.I_PORT
API_PORT = rigcfg.I_LISTEN_PORT
WRONG_PIN = "0" * 64                                   # R-API-21: the pin the CA makes unnecessary
LEAK_WINDOW_S = 12                                     # real traffic watched after a role change
EMIT_WAIT_S = 45                                       # networkd's LLDP interval is 30 s
NEIGHBOUR_WAIT_S = 75

KEEPALIVE = """import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', %d))
while True:
    s.sendto(b'keepalive', ('%s', %d))
    time.sleep(0.5)
"""
SEND = """import socket, sys, time
src, sport, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((src, sport))
for i in range(n):
    for d in sys.argv[4:]:
        host, port = d.rsplit(':', 1)
        s.sendto(b'\\0' * 300, (host, int(port)))
    time.sleep(0.2)
"""
LISTENER = """import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', %d))
s.listen(8)
while True:
    c, a = s.accept()
    c.sendall(b'i5 ' + sys.argv[1].encode() + b'\\n')
    c.close()
"""
HTTPS = """import http.client, socket, ssl, sys
ip, port, ca, path, token = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
ctx = ssl.create_default_context(cafile=ca) if ca != '-' else ssl.create_default_context()
ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
try:
    if path == '-':
        with socket.create_connection((ip, port), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=ip) as t:
                print('OK', ','.join(v for k, v in t.getpeercert().get('subjectAltName', ())))
    else:
        c = http.client.HTTPSConnection(ip, port, context=ctx, timeout=8)
        c.request('GET', path, headers={'Authorization': 'Bearer ' + token} if token != '-' else {})
        print('STATUS', c.getresponse().status)
except Exception as e:
    print('FAIL', type(e).__name__, str(e)[:140])
"""


# ------------------------------------------------------------------ pure judges (tests/test_rig_suite.py PhaseI)
def guard_judge(chain, counter):
    """R-NAT-8: `nft list chain inet dmz nat_guard` and `nft list counter inet dmz nat_leak` -> (ok, the WAN device the rule names, detail)."""
    m = re.search(r'hook postrouting priority (?:srcnat \+ 10|110)\b[^\n]*', chain or "")
    r = re.search(r'oifname "([^"]+)" ip saddr @lan_nets counter name "?nat_leak"? drop', chain or "")
    c = counter_packets(counter)
    ok = bool(m and r and c is not None)
    return ok, (r.group(1) if r else None), f"hook {'ok' if m else 'missing'}, rule {'ok on ' + r.group(1) if r else 'missing'}, counter {'at ' + str(c) + ' packets' if c is not None else 'missing'}"


def counter_packets(text):
    """`nft list counter ...` -> packets, None when it is not a counter."""
    m = re.search(r"packets (\d+) bytes \d+", text or "")
    return int(m.group(1)) if m else None


def found_flows(text):
    """`dmzctl conn nat-heal --check`: [(proto, src, sport, dst, dport)] for each listed entry (R-NAT-9: `udp 192.168.17.50:51820 -> 10.77.0.165:9200`)."""
    out = []
    for ln in (text or "").splitlines():
        m = re.match(r"^(\w+) (\d+\.\d+\.\d+\.\d+)(?::(\d+))? -> (\d+\.\d+\.\d+\.\d+)(?::(\d+))?\s*$", ln.strip())
        if m:
            out.append((m.group(1), m.group(2), int(m.group(3)) if m.group(3) else None, m.group(4), int(m.group(5)) if m.group(5) else None))
    return out


def heal_deleted(text):
    """`dmzctl conn nat-heal` summary -> how many entries it says it deleted (0 when it found none)."""
    m = re.search(r"; deleted (\d+):", text or "")
    return int(m.group(1)) if m else 0


def heal_none(text):
    return "no conntrack entry leaves the WAN without NAT" in (text or "")


def capture_sources(text):
    """tcpdump -n output -> the IPv4 source of each packet line."""
    return re.findall(r"(?:\bIP |: )(\d+\.\d+\.\d+\.\d+)\.\d+ > \d+\.\d+\.\d+\.\d+\.\d+:", text or "")


def conntrack_natted(text, client, sport, dport):
    """`conntrack -L -p udp -o extended` -> True when the entry of client:sport -> :dport has a reply tuple whose destination is not the client (the source was rewritten:
    NAT), False when it replies to the client itself (an entry without NAT), None when there is no such entry."""
    for ln in (text or "").splitlines():
        m = re.search(r"src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+).*?src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)", ln)
        if m and m.group(1) == client and int(m.group(3)) == sport and int(m.group(4)) == dport:
            return m.group(6) != client
    return None


def lldp_frames(text):
    """tcpdump -e output -> the number of LLDP frames (not the tcpdump header lines)."""
    return len(re.findall(r"ethertype LLDP", text or ""))


def lan_sourced(sources, prefix="192.168.17."):
    return [s for s in sources if s.startswith(prefix)]


def findings(fs, check):
    return [f for f in fs if f.get("check") == check]


def ca_status(text):
    """`dmzctl ha ca status` -> {ca (the CA's end date), by_ca, until, days, names, ca_sha}; None where a line is missing."""
    out = {"ca": None, "ca_sha": None, "by_ca": False, "until": None, "days": None, "names": []}
    m = re.search(r"^pair CA\s+(.+?), sha256 (\w+), valid until (\d{4}-\d\d-\d\d)", text or "", re.M)
    if m:
        out["ca"], out["ca_sha"] = m.group(3), m.group(2)
    m = re.search(r"^API cert\s+\S+, (issued by the pair CA|self-signed|NOT issued by the pair CA[^,]*), valid until (\d{4}-\d\d-\d\d) \((-?\d+) days\)", text or "", re.M)
    if m:
        out["by_ca"] = m.group(1) == "issued by the pair CA"
        out["until"], out["days"] = m.group(2), int(m.group(3))
    m = re.search(r"^names\s+(.*)$", text or "", re.M)
    if m:
        out["names"] = m.group(1).split()
    return out


def cert_names_judge(names, want, never):
    """R-API-19: every name of `want` is in the certificate, none of `never` (the WAN side). (ok, detail)"""
    miss = [w for w in want if w not in names]
    bad = [n for n in never if n in names]
    return not miss and not bad, f"names {names}: missing {miss}, WAN-side {bad}"


def tls_result(text):
    """The HTTPS script's last line -> ("OK", [sans]) | ("STATUS", code) | ("FAIL", reason)."""
    last = (text or "").strip().splitlines()[-1:] or [""]
    p = last[0].split(" ", 1)
    if p[0] == "OK":
        return "OK", [x for x in (p[1] if len(p) > 1 else "").split(",") if x]
    if p[0] == "STATUS" and len(p) > 1 and p[1].isdigit():
        return "STATUS", int(p[1])
    return "FAIL", last[0]


def set_elements(text):
    """`nft list set ...` -> the IPv4 addresses in its elements."""
    m = re.search(r"elements = \{(.*?)\}", text or "", re.S)
    return re.findall(r"\b(\d+\.\d+\.\d+\.\d+)\b", m.group(1)) if m else []


def dhcp_rules_judge(chain):
    """R-DHCP-15 / R-FW-17 item 1a: both counting rules are in the input chain after `iif "lo" accept` and before `ct state invalid drop` and `ct state established,related
    accept`, and carry no verdict. (ok, detail)"""
    lines = [ln.strip() for ln in (chain or "").splitlines()]

    def at(pat):
        for i, ln in enumerate(lines):
            if re.search(pat, ln):
                return i
        return None
    lo, inv, est = at(r'^iif(name)? "?lo"? accept'), at(r"^ct state invalid drop"), at(r"^ct state established,related accept")
    rows = {}
    for kind, sport in (("relay", 67), ("client", 68)):
        i = at(rf'udp sport {sport} udp dport 67 counter name "?dhcp_{kind}_to_vip"? update @dhcp_{kind}_to_vip_src')
        rows[kind] = i
    if None in rows.values() or None in (lo, inv, est):
        return False, f"rules {rows}, lo {lo}, invalid {inv}, established {est}"
    verdict = []
    for kind, i in rows.items():
        body = lines[i].split(" comment ")[0]
        if re.search(r"\b(accept|drop|reject|return|jump|goto|queue)\b", body):
            verdict.append(kind)
    ordered = lo < rows["relay"] < inv and lo < rows["client"] < inv and rows["client"] < est and rows["relay"] < est
    return ordered and not verdict, f"order {'ok' if ordered else 'WRONG'} (lo {lo}, rules {rows}, invalid {inv}, established {est}), verdict in {verdict or 'none'}"


def dhcp_vip_judge(fs, sender, kind):
    """The doctor's `dhcp.vip` findings (R-DHCP-15, AL-DHCP-1): a relay is a defect with the id naming the sender; a client is listed OK and never a defect. (ok, detail)"""
    own = findings(fs, "dhcp.vip")
    defects = [f for f in own if f.get("level") == "defect"]
    if kind == "relay":
        hit = [f for f in defects if f.get("alert") == "AL-DHCP-1" and sender in f.get("text", "")]
        return bool(hit), f"{len(defects)} defect(s), {len(hit)} naming {sender}: {[f.get('text', '')[:80] for f in defects[:1]]}"
    listed = [f for f in own if f.get("level") == "ok" and sender in f.get("text", "")]
    return bool(listed) and not defects, f"{len(listed)} OK line(s) naming {sender}, {len(defects)} defect(s)"


def local_port_judge(ruleset, port, lan_ifaces):
    """R-FW-41: every rule of the ruleset that matches `dport <port>` is an accept on one of the LAN interfaces, and at least one exists. (rules, ok, detail)"""
    rules = [ln.strip() for ln in (ruleset or "").splitlines() if re.search(rf"\bdport {port}\b", ln)]
    bad = [r for r in rules if not (re.match(r'iifname "([^"]+)"', r) and re.match(r'iifname "([^"]+)"', r).group(1) in lan_ifaces and r.split(" comment ")[0].rstrip().endswith("accept"))]
    return rules, bool(rules) and not bad, f"{len(rules)} rule(s) with dport {port}, {len(bad)} not an accept on {sorted(lan_ifaces)}: {(bad or rules)[:1]}"


def lldp_flags(text):
    """A .network file -> (LLDP=yes present, EmitLLDP=nearest-bridge present, LLDP=no or EmitLLDP=no present)."""
    t = "\n" + (text or "") + "\n"
    return "\nLLDP=yes\n" in t, "\nEmitLLDP=nearest-bridge\n" in t, "\nLLDP=no\n" in t or "\nEmitLLDP=no\n" in t


def network_files(text):
    """`grep -H` style dump of the dmzd .network files -> {file: {"name": Name=, "text": content}}. The dump separates files with `=== <path>` lines."""
    out = {}
    for chunk in re.split(r"^=== ", text or "", flags=re.M)[1:]:
        head, _, body = chunk.partition("\n")
        m = re.search(r"^Name=(\S+)", body, re.M)
        out[head.strip().rsplit("/", 1)[-1]] = {"name": m.group(1) if m else None, "text": body}
    return out


def lldp_neighbours(text):
    """`networkctl lldp --json=short` -> the number of neighbours (None when it is not JSON)."""
    try:
        d = json.loads(text)
    except (TypeError, ValueError):
        return None
    if isinstance(d, dict):
        d = d.get("Neighbors") or d.get("neighbors") or d.get("Neighbours") or []
    n = 0
    for x in d if isinstance(d, list) else []:
        for k in ("Neighbors", "neighbors", "Neighbours"):
            if isinstance(x, dict) and k in x:
                n += len(x[k] or [])
                break
        else:
            n += 1
    return n


def push_words(out):
    """R-CLI-87: the result line of `dmzctl ha sync push` -> pushed | nothing | planned | failed | refused."""
    t = out or ""
    if "push FAILED" in t:
        return "failed"
    if t.startswith("nothing pushed:"):
        return "refused"
    if "nothing to push: the peer already has" in t:
        return "nothing"
    if "nothing to push: the peer planned" in t:
        return "planned"
    if "pushed: the peer planned" in t:
        return "pushed"
    return "unknown"


def standby_warned(err):
    return "WARNING: this node is the standby" in (err or "")


def tokens_replicated(text, name):
    """The token file of a node -> True when it holds a token `name` with replicated=true (R-API-23)."""
    try:
        d = json.loads(text)
    except (TypeError, ValueError):
        return False

    def walk(x):
        if isinstance(x, dict):
            if x.get("name") == name and x.get("replicated") is True:
                return True
            return any(walk(v) for v in x.values())
        if isinstance(x, list):
            return any(walk(v) for v in x)
        return False
    return walk(d)


def mcp_requests():
    """The stdin of one dmz-mcp session that calls dmz_sync_status (R-AI-10)."""
    return "\n".join(json.dumps(m) for m in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dmz_sync_status", "arguments": {}}})) + "\n"


def mcp_report(stdout):
    """The stdout of that session -> the tool's JSON report (a dict), None when the call failed."""
    for ln in (stdout or "").splitlines():
        try:
            m = json.loads(ln)
        except ValueError:
            continue
        if m.get("id") == 2:
            res = m.get("result") or {}
            if res.get("isError"):
                return None
            try:
                return json.loads((res.get("content") or [{}])[0].get("text", ""))
            except ValueError:
                return None
    return None


# ------------------------------------------------------------------ helpers
def far():
    """What is beyond the WAN: the coordinator (rig-1), the fake ISP's service address (rig-sa)."""
    return ispfix.PROFILES["cliw"]["svc"] if SA else L.COORD_HOST


def ha_state():
    try:
        return open("/run/dmz/ha.state").read().strip().upper()
    except OSError:
        return ""


def write_file(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


def cap_start(dev, filt, secs, link=False):
    out = f"{I_DIR}/cap-{dev}-{int(time.time() * 1000) % 10**9}.txt"
    os.makedirs(I_DIR, exist_ok=True)
    fh = open(out, "w")
    p = subprocess.Popen(["timeout", str(secs), "tcpdump", "-n"] + (["-e"] if link else []) + ["-i", dev, "-l", "-Q", "out"] + filt.split(), stdout=fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return p, out, secs


def cap_end(cap):
    p, out, secs = cap
    try:
        p.wait(timeout=secs + 15)
    except subprocess.TimeoutExpired:
        p.kill()
    with contextlib.suppress(OSError):
        return open(out).read()
    return ""


def leak_packets():
    return counter_packets(L.sh("nft list counter inet dmz nat_leak")[1])


def doctor(d):
    return N.doctor(d)[1]


def apply_base(ctx, tid):
    rc, out = ctx.dut.apply(ctx.data["base"], tid)
    return rc


def apply_variant(ctx, tid, fn):
    """The baseline with fn applied to a copy; (rc, out)."""
    import copy
    cfg = copy.deepcopy(ctx.data["base"])
    fn(cfg)
    return ctx.dut.apply(cfg, tid)


def after_apply(ctx):
    """A re-apply of the pair must not move the roles: hosta MASTER, hostb BACKUP again before the next block (the shared-ha pair keeps its roles by itself)."""
    want = "MASTER" if ctx.node == "hosta" else "BACKUP"
    B.wait_state(ctx.dut, want, 90)


def serve_cmd(ctx):
    me = ctx.data["base"]["lan"]["address"].split("/")[0]
    return [os.path.join(L.HOME_DIR, "bin", "dmzd"), "serve", "--no-resolv-conf", "--config", ctx.dut.cfg_path, "--listen", f"{me}:{API_PORT}", "--audit", f"{I_DIR}/audit.log"]


def stop_daemon(ctx):
    p = ctx.data.pop("daemon", None)
    if p:
        p.terminate()
        with contextlib.suppress(Exception):
            p.wait(timeout=10)
        with contextlib.suppress(Exception):
            p.kill()
    L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock")


def start_daemon(ctx):
    """dmzd serve from the staged binaries (the rig nodes run no dmzd service) on this node's own LAN address, the default token, certificate and key files."""
    stop_daemon(ctx)
    os.makedirs(I_DIR, exist_ok=True)
    ctx.data["daemon"] = subprocess.Popen(serve_cmd(ctx), cwd=L.HOME_DIR, env=L.rig_env(), stdout=subprocess.DEVNULL, stderr=open(f"/tmp/dmzd-i-{ctx.node}.log", "w"))
    return bool(L.eventually(lambda: os.path.exists(N.SOCK) and N.api("GET", "/v1/version", timeout=10)[0] == 200, within=40, every=1))


def tls(ctx, ip, ca, path="-", token="-"):
    """On cli1, inside the LAN namespace: the HTTPS script against ip:8443. -> tls_result."""
    return tls_result(L.sh(f"python3 {I_DIR}/https.py {ip} {API_PORT} {ca} {path} {token}", ns=NS, timeout=40)[1])


# ------------------------------------------------------------------ setup
def i_apply(ctx):
    """The pair, as phase K: VRRP secret, the guard's sync key, rigcfg.i_pair, the pairing (Q-HA-28), the idempotent second apply."""
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        W.fail_gate(ctx, f"dut.prepare failed on {ctx.node}")
        return
    os.makedirs("/etc/dmz/ha", mode=0o700, exist_ok=True)
    write_file("/etc/dmz/ha/vrrp.secret", B.SECRET + "\n", 0o600)
    write_file(rigcfg.SYNC_KEY_FILE, rigcfg.SYNC_KEY + "\n", 0o600)
    macs = ctx.data["macs"] = {n: L.nic_mac(n) for n in ("ens18", "ens19", "ens20")}
    ctx.data["base"] = rigcfg.i_pair(ctx.node, macs, shared=SA)
    rc, out = d.apply(ctx.data["base"], "apply")
    if rc:
        W.fail_gate(ctx, f"the apply failed on {ctx.node}")
        return
    if not L.pair_now(ctx, d):
        W.fail_gate(ctx, f"the pair did not pin on {ctx.node}")
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("I.apply.second", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply changed={m.group(1) if m else '?'}")


def G(name, funcs, timeout=300):
    return N.G(name, funcs, timeout)


def pair(fn):
    return {"hosta": fn, "hostb": fn}


# ------------------------------------------------------------------ I1: the NAT-leak guard (R-NAT-8, R-NAT-9, R-NAT-10, AL-NAT-1)
def i1_guard(ctx):
    """Both nodes: the chain and the counter are loaded where the `lan -> wan` rule is (R-NAT-8), and the doctor starts clean."""
    t = ctx.t
    chain = L.sh("nft list chain inet dmz nat_guard")[1]
    cnt = L.sh("nft list counter inet dmz nat_leak")[1]
    ok, wan, why = guard_judge(chain, cnt)
    t.rec("I1.nat-guard", "PASS" if ok else "FAIL", f"R-NAT-8 {ctx.node}: chain nat_guard at postrouting srcnat+10 with the counted drop of a LAN source out of the WAN: {why}")
    ctx.data["wan"] = wan
    fs = findings(doctor(ctx.dut), "nat.leak")
    t.rec("I1.nat-guard.doctor", "PASS" if fs and all(f.get("level") in ("ok", "warn") for f in fs) else "FAIL",
          f"R-NAT-10 {ctx.node}: doctor nat.leak before any entry: {[(f.get('level'), f.get('text', '')[:80]) for f in fs]}")


def i1_client(ctx):
    """cli1: a UDP keepalive from a fixed source port (as WireGuard's) through the pair to what is beyond the WAN."""
    os.makedirs(I_DIR, exist_ok=True)
    write_file(f"{I_DIR}/keepalive.py", KEEPALIVE % (SRC_PORT, far(), DST_PORT))
    ok, out = L.systemd_run(KA_UNIT, f"python3 {I_DIR}/keepalive.py", ns=NS)
    ctx.t.rec("I1.client", "PASS" if ok else "FAIL", f"cli1: UDP keepalive {CLIENT}:{SRC_PORT} -> {far()}:{DST_PORT} every 0.5 s: {out[-80:]}")
    time.sleep(3)


def inject(dst, dport=DST_PORT, sport=SRC_PORT, proto="udp"):
    return L.sh(f"conntrack -D -p {proto} -s {CLIENT} -d {dst} --dport {dport} >/dev/null 2>&1; conntrack -I -p {proto} -s {CLIENT} -d {dst} --sport {sport} --dport {dport} -t 120 2>&1")


def i1_leak(ctx):
    """The active node: an entry without NAT is dropped and counted, never seen on the WAN device (R-NAT-8); listed, reported and deleted (R-NAT-9, R-NAT-10, AL-NAT-1)."""
    t, d = ctx.t, ctx.dut
    wan, dst = ctx.data.get("wan"), far()
    if not wan or ha_state() != "MASTER":
        t.rec("I1.leak.precondition", "FAIL", f"{ctx.node}: state {ha_state()!r}, WAN device {wan!r}: the block needs the active node with the guard loaded")
        return
    cap = cap_start(wan, f"udp and dst port {DST_PORT}", 6)
    time.sleep(4)
    srcs = capture_sources(cap_end(cap))
    ct = conntrack_natted(L.sh("conntrack -L -p udp -o extended 2>/dev/null")[1], CLIENT, SRC_PORT, DST_PORT)
    t.rec("I1.natted", "PASS" if srcs and not lan_sourced(srcs) and ct is True else "FAIL",
          f"R-NAT-3: before the entry, the keepalive leaves {wan} with {sorted(set(srcs))} (never a 192.168.17.x source) and its conntrack entry is NATed (reply tuple rewritten: {ct})")
    c0 = leak_packets()
    cap = cap_start(wan, f"udp and dst port {DST_PORT}", 10)
    rc, out = inject(dst)
    time.sleep(7)
    c1 = leak_packets()
    srcs = capture_sources(cap_end(cap))
    if not t.rec("I1.inject", "PASS" if rc == 0 else "FAIL", f"conntrack -I of an entry without NAT {CLIENT}:{SRC_PORT} -> {dst}:{DST_PORT} (as conntrackd's commit): rc={rc} {out[-100:]}"):
        return
    t.rec("I1.counted", "PASS" if c0 is not None and c1 is not None and c1 > c0 else "FAIL", f"R-NAT-8: nat_leak {c0} -> {c1} packets while the keepalive hit the entry")
    t.rec("I1.never-leaves", "PASS" if not lan_sourced(srcs) else "FAIL", f"R-NAT-8: a packet with a LAN source left {wan}: {lan_sourced(srcs)[:3] or 'none'} (seen on the wire {sorted(set(srcs))})")
    rc, out = d.dmzctl(["conn", "nat-heal", "--check"])
    fl = found_flows(out)
    t.rec("I1.check-lists", "PASS" if rc == 0 and ("udp", CLIENT, SRC_PORT, dst, DST_PORT) in fl and heal_deleted(out) == 0 else "FAIL", f"R-NAT-9: `conn nat-heal --check` lists the entry and deletes nothing: rc={rc} {fl[:3]}")
    fs = findings(doctor(d), "nat.leak")
    t.rec("I1.doctor-defect", "PASS" if any(f.get("level") == "defect" and f.get("alert") == "AL-NAT-1" for f in fs) else "FAIL",
          f"R-NAT-10, AL-NAT-1: doctor nat.leak is a defect while the entry exists: {[(f.get('level'), f.get('alert'), f.get('text', '')[:80]) for f in fs]}")
    rc, out = d.dmzctl(["conn", "nat-heal", "--why", "rig-I1"])
    t.rec("I1.heal", "PASS" if rc == 0 and heal_deleted(out) >= 1 else "FAIL", f"R-NAT-9: `conn nat-heal` deleted the entry: rc={rc} {out[-200:]}")
    rc, out = d.dmzctl(["conn", "nat-heal", "--check"])
    t.rec("I1.healed", "PASS" if rc == 0 and heal_none(out) and not found_flows(out) else "FAIL", f"R-NAT-9: nothing is left without NAT: {out[-120:]}")
    c2 = leak_packets()
    cap = cap_start(wan, f"udp and dst port {DST_PORT}", 7)
    time.sleep(5)
    srcs = capture_sources(cap_end(cap))
    c3 = leak_packets()
    ct = conntrack_natted(L.sh("conntrack -L -p udp -o extended 2>/dev/null")[1], CLIENT, SRC_PORT, DST_PORT)
    t.rec("I1.natted-again", "PASS" if srcs and not lan_sourced(srcs) and c3 == c2 and ct is True else "FAIL",
          f"R-NAT-9: the next packet made a NATed entry (conntrack reply tuple rewritten: {ct}): sources on the wire {sorted(set(srcs))}, nat_leak {c2} -> {c3}")
    fs = findings(doctor(d), "nat.leak")
    t.rec("I1.doctor-after", "PASS" if fs and not any(f.get("level") == "defect" for f in fs) and any(f.get("alert") == "AL-NAT-1" and f.get("level") == "warn" for f in fs) else "FAIL",
          f"R-NAT-10: no entry left, the dropped packets are a warning: {[(f.get('level'), f.get('alert')) for f in fs]}")


MCAST = ["224.0.0.251:5353", "239.255.255.250:1900", "169.254.169.254:80", "255.255.255.255:9201", "192.168.17.255:9201"]


def i1_mcast(ctx):
    """R-NAT-9: multicast, broadcast and link-local never count and are never selected (found by bed V5.off: the box's own IGMP report). The active node injects entries to a
    multicast and a link-local destination; cli1 sends datagrams to every kind."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if me == "cli1":
        if not W.kv_get(ctx, "i1.mc.go", 120):
            t.rec("I1.mcast.sent", "FAIL", "the active node did not start the block")
            return
        write_file(f"{I_DIR}/send.py", SEND)
        rc, out = L.sh(f"python3 {I_DIR}/send.py {CLIENT} 5353 5 " + " ".join(MCAST), ns=NS, timeout=60)
        t.rec("I1.mcast.sent", "PASS" if rc == 0 else "FAIL", f"cli1 sent 5 datagrams to each of {MCAST}: rc={rc} {out[-80:]}")
        W.kv_put(ctx, "i1.mc.done", "1")
        return
    if me != "hosta" or ha_state() != "MASTER":
        return
    c0 = leak_packets()
    made = []
    for dst, dport, sport in (("224.0.0.251", 5353, 5353), ("169.254.169.254", 80, 5354)):
        rc, out = inject(dst, dport, sport)
        made.append((dst, dport, sport))
        if rc:
            t.skip(f"I1.never-selected.{dst}", f"conntrack could not insert the entry to {dst} (rc={rc}: {out[-80:]}): not judged")
            made.pop()
    W.kv_put(ctx, "i1.mc.go", "1")
    W.kv_get(ctx, "i1.mc.done", 120)
    time.sleep(2)
    rc, out = d.dmzctl(["conn", "nat-heal", "--check"])
    fl = found_flows(out)
    for dst, dport, sport in made:
        t.rec(f"I1.never-selected.{dst}", "PASS" if rc == 0 and not [f for f in fl if f[3] == dst] else "FAIL",
              f"R-NAT-9: the entry without NAT to {dst} is not selected (it cannot be forwarded to the WAN): rc={rc} listed {fl[:3]}")
    c1 = leak_packets()
    t.rec("I1.mcast-not-counted", "PASS" if c0 is not None and c1 == c0 else "FAIL", f"R-NAT-8: multicast, link-local and broadcast datagrams from the LAN: nat_leak {c0} -> {c1}")
    for dst, dport, sport in made:
        L.sh(f"conntrack -D -p udp -s {CLIENT} -d {dst} --dport {dport} >/dev/null 2>&1")


def i1_standby(ctx):
    """rig-sa: the standby has no WAN device (it sends through the active node, R-SW-35), so an entry without NAT on it is never selected (R-NAT-9)."""
    t, d = ctx.t, ctx.dut
    if ctx.node != "hostb":
        return
    if not SA:
        t.skip("I1.standby", "rig-1: the standby of a VIP pair holds the WAN device and has no traffic: the shared-WAN standby is judged on rig-sa")
        return
    if ha_state() != "BACKUP":
        t.rec("I1.standby", "FAIL", f"hostb is {ha_state()!r}, want BACKUP")
        return
    rc, out = inject(far())
    rc2, chk = d.dmzctl(["conn", "nat-heal", "--check"])
    t.rec("I1.standby", "PASS" if rc == 0 and rc2 == 0 and not found_flows(chk) else "FAIL", f"R-NAT-9: an entry without NAT on the standby (no WAN device) is not selected: inject rc={rc}, check rc={rc2} {chk[-120:]}")
    L.sh(f"conntrack -D -p udp -s {CLIENT} -d {far()} --dport {DST_PORT} >/dev/null 2>&1")


def measure(ctx, label):
    """The node that is active now: real traffic for LEAK_WINDOW_S s must not raise nat_leak, and no entry without NAT is left (R-NAT-8, R-NAT-9, R-NAT-10)."""
    t, d = ctx.t, ctx.dut
    c0 = leak_packets()
    time.sleep(LEAK_WINDOW_S)
    c1 = leak_packets()
    rc, out = d.dmzctl(["conn", "nat-heal", "--check"])
    fs = findings(doctor(d), "nat.leak")
    ct = conntrack_natted(L.sh("conntrack -L -p udp -o extended 2>/dev/null")[1], CLIENT, SRC_PORT, DST_PORT)
    t.rec(f"I1.{label}-flow", "PASS" if ct is True else "FAIL", f"R-NAT-8 {ctx.node} ({ha_state()}): the keepalive really runs through this node after the {label}, in a NATed conntrack entry ({ct}); without it the counter below proves nothing")
    t.rec(f"I1.{label}-counter", "PASS" if c0 is not None and c1 == c0 else "FAIL", f"R-NAT-8 {ctx.node} ({ha_state()}): nat_leak {c0} -> {c1} over {LEAK_WINDOW_S} s of real traffic after the {label}")
    t.rec(f"I1.{label}-no-entry", "PASS" if rc == 0 and not found_flows(out) and not any(f.get("level") == "defect" for f in fs) else "FAIL",
          f"R-NAT-9, R-NAT-10 {ctx.node}: no entry without NAT after the {label}: rc={rc} {found_flows(out)[:2]} doctor {[f.get('level') for f in fs]}")


def i1_fo(ctx):
    t, d = ctx.t, ctx.dut
    if ctx.node == "hosta":
        rc, out = d.dmzctl(["ha", "failover", "--wait", "20"])
        t.rec("I1.failover", "PASS" if rc == 0 else "FAIL", f"dmzctl ha failover --wait 20 on hosta: rc={rc} {out[-100:]!r}")
        return
    st = B.wait_state(d, "MASTER", 60)
    t.rec("I1.takeover", "PASS" if st == "MASTER" else "FAIL", f"hostb is {st} after the failover")
    if st == "MASTER":
        time.sleep(4)
        measure(ctx, "failover")


def i1_back_check(ctx):
    if ctx.node == "hosta" and ha_state() == "MASTER":
        measure(ctx, "takeback")


def i1_end(ctx):
    if ctx.node == "cli1":
        L.stop_unit(KA_UNIT)
    ctx.t.rec("I1.end", "PASS", f"{ctx.node}: keepalive stopped, injected entries are gone with the heal")


# ------------------------------------------------------------------ I3: DHCP sent to the VIP (R-DHCP-15, AL-DHCP-1)
def dhcp_counts():
    return {k: counter_packets(L.sh(f"nft list counter inet dmz dhcp_{k}_to_vip")[1]) for k in ("relay", "client")}


def dhcp_senders():
    return {k: set_elements(L.sh(f"nft list set inet dmz dhcp_{k}_to_vip_src")[1]) for k in ("relay", "client")}


def i3_before(ctx):
    t = ctx.t
    chain = L.sh("nft list chain inet dmz input")[1]
    ok, why = dhcp_rules_judge(chain)
    t.rec("I3.rules", "PASS" if ok else "FAIL", f"R-DHCP-15 {ctx.node}: the two counting rules sit after `iif lo accept`, before `ct state invalid drop`, and carry no verdict: {why}")
    # The sets keep a sender for an hour (R-DHCP-15): a node that held the VIP earlier in the run (phase A's failovers) still lists what it saw then.
    # Flush them so the standby's "lists nothing" judges this block only (run 1294: hostb listed cli1 from an earlier hold, counters +0).
    L.sh("nft flush set inet dmz dhcp_relay_to_vip_src; nft flush set inet dmz dhcp_client_to_vip_src")
    ctx.data["dhcp0"] = dhcp_counts()
    if ctx.data["dhcp0"]["client"] is None:
        t.rec("I3.counters", "FAIL", f"{ctx.node}: the counters dhcp_relay_to_vip and dhcp_client_to_vip are not loaded")


def i3_send(ctx):
    """cli1: five unicast datagrams from port 68 to the VIP (counted), and three rounds that must never count: the limited and the subnet broadcast, and unicast to each node's own address."""
    t = ctx.t
    write_file(f"{I_DIR}/send.py", SEND)
    rc1, out1 = L.sh(f"python3 {I_DIR}/send.py {CLIENT} 68 5 {VIP}:67", ns=NS, timeout=60)
    other = ["255.255.255.255:67", "192.168.17.255:67", f"{REAL['hosta']}:67", f"{REAL['hostb']}:67"]
    rc2, out2 = L.sh(f"python3 {I_DIR}/send.py {CLIENT} 68 3 " + " ".join(other), ns=NS, timeout=60)
    t.rec("I3.sent", "PASS" if rc1 == 0 and rc2 == 0 else "FAIL", f"cli1: 5 unicast datagrams {CLIENT}:68 -> {VIP}:67, then 3 rounds to {other}: rc={rc1}/{rc2} {(out1 + out2)[-80:]}")
    time.sleep(2)


def i3_client(ctx):
    """Both nodes: the node that holds the VIP counted exactly the five and lists the sender, the other counted nothing (R-DHCP-15); the doctor lists a client and raises nothing."""
    t, d = ctx.t, ctx.dut
    now, before = dhcp_counts(), ctx.data.get("dhcp0") or {}
    delta = {k: (now[k] or 0) - (before.get(k) or 0) for k in now}
    holder = ha_state() == "MASTER"
    if holder:
        t.rec("I3.counted", "PASS" if delta["client"] == 5 and delta["relay"] == 0 else "FAIL",
              f"R-DHCP-15 {ctx.node} (holds the VIP): dhcp_client_to_vip +{delta['client']} (want exactly 5: the broadcasts and the unicast to the nodes' own addresses never count), dhcp_relay_to_vip +{delta['relay']}")
        snd = dhcp_senders()
        t.rec("I3.sender-listed", "PASS" if CLIENT in snd["client"] and CLIENT not in snd["relay"] else "FAIL", f"R-DHCP-15: the sender sets {snd}")
        ok, why = dhcp_vip_judge(doctor(d), CLIENT, "client")
        t.rec("I3.client-not-raised", "PASS" if ok else "FAIL", f"R-DHCP-15, AL-DHCP-1: the doctor lists a client and raises nothing: {why}")
    else:
        t.rec("I3.standby-counts-nothing", "PASS" if delta["client"] == 0 and delta["relay"] == 0 and not any(dhcp_senders().values()) else "FAIL",
              f"R-DHCP-15 {ctx.node} (standby, never receives a frame for the VIP): counters +{delta}, senders {dhcp_senders()}")
    ctx.data["dhcp1"] = now


def i3_relay_send(ctx):
    write_file(f"{I_DIR}/send.py", SEND)
    rc, out = L.sh(f"python3 {I_DIR}/send.py {CLIENT} 67 3 {VIP}:67", ns=NS, timeout=60)
    ctx.t.rec("I3.relay-sent", "PASS" if rc == 0 else "FAIL", f"cli1 (as a relay agent: source port 67): 3 unicast datagrams to {VIP}:67: rc={rc} {out[-80:]}")
    time.sleep(2)


def i3_relay(ctx):
    """A relay pointed at the VIP: counted, listed, and raised as AL-DHCP-1 by the doctor; the DHCP verdict is unchanged: the rule has none (checked in I3.rules)."""
    t, d = ctx.t, ctx.dut
    now, before = dhcp_counts(), ctx.data.get("dhcp1") or {}
    delta = {k: (now[k] or 0) - (before.get(k) or 0) for k in now}
    if ha_state() == "MASTER":
        t.rec("I3.relay-counted", "PASS" if delta["relay"] == 3 and delta["client"] == 0 else "FAIL", f"R-DHCP-15 {ctx.node}: dhcp_relay_to_vip +{delta['relay']} (want 3), dhcp_client_to_vip +{delta['client']}")
        ok, why = dhcp_vip_judge(doctor(d), CLIENT, "relay")
        t.rec("I3.relay-raised", "PASS" if ok else "FAIL", f"R-DHCP-15, AL-DHCP-1: the doctor raises a relay (critical, naming the sender): {why}")
    else:
        t.rec("I3.relay-standby", "PASS" if delta["relay"] == 0 else "FAIL", f"R-DHCP-15 {ctx.node} (standby): dhcp_relay_to_vip +{delta['relay']}")


def i3_clean(ctx):
    """The sets keep a sender for an hour: flush them so the later blocks (and a second run) start without an AL-DHCP-1."""
    if ctx.node in ("hosta", "hostb"):
        L.sh("nft flush set inet dmz dhcp_relay_to_vip_src; nft flush set inet dmz dhcp_client_to_vip_src")
        ctx.t.rec("I3.clean", "PASS" if not any(dhcp_senders().values()) else "FAIL", f"{ctx.node}: the sender sets are empty again")


# ------------------------------------------------------------------ I5: firewall.local_ports (R-FW-41)
def lan_ifaces(ctx):
    return {ctx.data["base"]["lan"]["name"]}


def i5_on(ctx):
    t = ctx.t
    rc, out = apply_variant(ctx, "I5.on", lambda c: rigcfg.i_local_ports(c))
    after_apply(ctx)
    write_file(f"{I_DIR}/listen.py", LISTENER % PORT)
    ok, lo = L.systemd_run(LISTEN_UNIT, f"python3 {I_DIR}/listen.py {ctx.node}")
    rules, good, why = local_port_judge(L.sh("nft list ruleset")[1], PORT, lan_ifaces(ctx))
    t.rec("I5.local-ports", "PASS" if rc == 0 and good else "FAIL", f"R-FW-41 {ctx.node}: apply rc={rc}; the input rule for tcp {PORT} exists on the LAN interface only: {why}; listener up={ok}")
    t.rec("I5.local-ports.comment", "PASS" if rules and all(f"local tcp {PORT}" in r for r in rules) else "FAIL", f"R-FW-41: the rule's comment names it (`local tcp {PORT}: rig phase I`): {rules[:1]}")


def i5_probe(ctx):
    t = ctx.t
    if ctx.node == "cli1":
        for tag, ip in (("vip", VIP), ("hosta", REAL["hosta"]), ("hostb", REAL["hostb"])):
            r = L.tcp_probe(ip, PORT, timeout=4, ns=NS)
            t.rec(f"I5.lan-reaches.{tag}", "PASS" if r == "open" else "FAIL", f"R-FW-41: the LAN client connects to {ip}:{PORT}: {r}")
    elif ctx.node == "cliw":
        addrs = [L.ip_of("hosta"), L.ip_of("hostb")] + ([] if SA else [L.VIP_WAN])
        res = {a: L.tcp_probe(a, PORT, timeout=4) for a in addrs}
        t.rec("I5.wan-refused", "PASS" if all(r != "open" for r in res.values()) else "FAIL", f"R-FW-41: from the WAN side {res}: the port is never opened on the WAN")


def i5_off(ctx):
    t = ctx.t
    rc = apply_base(ctx, "I5.off")
    after_apply(ctx)
    L.stop_unit(LISTEN_UNIT)
    gone = f"dport {PORT}" not in L.sh("nft list ruleset")[1]
    t.rec("I5.removed", "PASS" if rc == 0 and gone else "FAIL", f"R-FW-41 {ctx.node}: the key removed and applied: rc={rc}, no rule with dport {PORT} is left: {gone}")


def i5_probe_off(ctx):
    if ctx.node == "cli1":
        r = L.tcp_probe(VIP, PORT, timeout=4, ns=NS)
        ctx.t.rec("I5.lan-closed", "PASS" if r != "open" else "FAIL", f"R-FW-41: with the key gone the LAN client no longer reaches {VIP}:{PORT}: {r}")


# ------------------------------------------------------------------ I6: LLDP (R-LINK-11..15, AL-LINK-1)
def net_dump():
    return L.sh("for f in /etc/systemd/network/*-dmz-*.network; do echo \"=== $f\"; cat \"$f\"; done")[1]


def lldp_check_files(ctx, label, wan_emits):
    """The dmzd .network files by interface: the LAN and the HA link carry LLDP=yes and EmitLLDP=nearest-bridge; the WAN file(s) carry EmitLLDP only where wan_emits."""
    t = ctx.t
    files = network_files(net_dump())
    base = ctx.data["base"]
    lan, ha = base["lan"]["name"], base["ha"]["interface"]["name"]
    wan_names = {base["wan"]["name"], "ens18", "wan0"}
    got = {nm: (f["name"], lldp_flags(f["text"])) for nm, f in files.items()}
    lan_f = [v for v in got.values() if v[0] == lan]
    ha_f = [v for v in got.values() if v[0] == ha]
    wan_f = [v for v in got.values() if v[0] in wan_names]
    t.rec(f"I6.{label}.lan-files", "PASS" if lan_f and all(v[1][0] and v[1][1] for v in lan_f) else "FAIL", f"R-LINK-14 {ctx.node}: the LAN .network file ({lan}) has LLDP=yes and EmitLLDP=nearest-bridge: {lan_f}")
    t.rec(f"I6.{label}.ha-files", "PASS" if ha_f and all(v[1][0] and v[1][1] for v in ha_f) else "FAIL", f"R-LINK-14 {ctx.node}: the HA-link file ({ha}) has both lines (the top-level default reaches ha.interface): {ha_f}")
    emits = [v for v in wan_f if v[1][1]]
    if not wan_f:
        t.skip(f"I6.{label}.wan-files", f"no dmzd .network file names {sorted(wan_names)} on {ctx.node}: the WAN file cannot be judged ({sorted(got)})")
    else:
        t.rec(f"I6.{label}.wan-files", "PASS" if bool(emits) == wan_emits else "FAIL",
              f"R-LINK-14 {ctx.node}: the WAN file(s) {sorted(wan_names)} {'carry' if wan_emits else 'never carry'} EmitLLDP (the top-level default never reaches the WAN's advertise): {wan_f}")
    return lan, wan_names


def emits_on(dev, secs):
    """A frame of LLDP (ethertype 0x88cc) that this node itself sent on dev within secs."""
    cap = cap_start(dev, "ether proto 0x88cc", secs, link=True)
    out = cap_end(cap)
    return lldp_frames(out) > 0, out


def i6_lan(ctx):
    t, d = ctx.t, ctx.dut
    rc, out = apply_variant(ctx, "I6.on", lambda c: rigcfg.i_lldp(c))
    after_apply(ctx)
    t.rec("I6.apply", "PASS" if rc == 0 else "FAIL", f"R-LINK-14 {ctx.node}: apply with lldp: {{enabled: true, advertise: true}}: rc={rc} {out[-120:] if rc else ''}")
    if rc:
        return
    lan, wan_names = lldp_check_files(ctx, "lan", wan_emits=False)
    # frames: the LAN port sends them (EmitLLDP), the physical WAN port (ens18, the management path) never does without its own advertise
    cap_lan = cap_start(lan, "ether proto 0x88cc", EMIT_WAIT_S, link=True)
    cap_wan = cap_start("ens18", "ether proto 0x88cc", EMIT_WAIT_S, link=True)
    time.sleep(EMIT_WAIT_S + 2)
    o_lan, o_wan = cap_end(cap_lan), cap_end(cap_wan)
    t.rec("I6.lan-emits", "PASS" if lldp_frames(o_lan) > 0 else "FAIL", f"R-LINK-14 {ctx.node}: {lldp_frames(o_lan)} LLDP frame(s) left {lan} within {EMIT_WAIT_S} s: {o_lan.strip()[-120:]!r}")
    t.rec("I6.wan-silent", "PASS" if lldp_frames(o_wan) == 0 and "listening on ens18" in o_wan else "FAIL",
          f"R-LINK-14 {ctx.node}: {lldp_frames(o_wan)} LLDP frame(s) left ens18 (the WAN, the management path; the capture ran: {'listening on ens18' in o_wan})")
    rc, out = L.sh("networkctl lldp --json=short")
    n = lldp_neighbours(out) if rc == 0 else None
    t.rec("I6.networkctl", "PASS" if rc == 0 and n is not None else "FAIL", f"R-LINK-11 {ctx.node}: `networkctl lldp --json=short` runs and parses: rc={rc}, {n} neighbour(s)")
    end = time.time() + NEIGHBOUR_WAIT_S
    while (n or 0) == 0 and time.time() < end:
        time.sleep(5)
        rc, out = L.sh("networkctl lldp --json=short")
        n = lldp_neighbours(out) if rc == 0 else n
    rc2, st = d.dmzctl(["status", "lldp"])
    if rc2 != 0:
        t.rec("I6.status-lldp", "FAIL", f"R-LINK-15 {ctx.node}: `dmzctl status lldp` rc={rc2} {st[-160:]}")
    elif n:
        t.rec("I6.status-lldp", "PASS" if "LLDP is not enabled" not in st and (lan in st or "ens20" in st) else "FAIL", f"R-LINK-13, R-LINK-15 {ctx.node}: a neighbour is heard ({n}) and `dmzctl status lldp` lists it: {st[:160]!r}")
    else:
        t.rec("I6.status-lldp", "PASS" if "LLDP is not enabled" in st else "FAIL", f"R-LINK-15 {ctx.node}: `dmzctl status lldp` runs (rc 0) and says there is no neighbour: {st[:120]!r}")
        t.skip("I6.neighbour", f"no neighbour on this fabric: {ctx.node} sent LLDP (frames seen on {lan}) but nothing was heard in {NEIGHBOUR_WAIT_S} s (the hypervisor bridges do not forward 01:80:c2:00:00:0e); R-LINK-11 to R-LINK-13 on a real neighbour stay without a rig verdict")


def i6_wan(ctx):
    """The WAN's own advertise: allowed, never silent (R-LINK-14, AL-LINK-1); vip pair only (the shared WAN's underlay keeps LLDP=no). Then the baseline again."""
    t, d = ctx.t, ctx.dut
    if SA:
        t.skip("I6.wan-advertise", "rig-sa: the shared WAN is a macvlan on the underlay, whose .network file keeps LLDP=no and EmitLLDP=no (R-LINK-14): the WAN advertise warning is judged on the vip pair")
        apply_base(ctx, "I6.off")
        after_apply(ctx)
        return
    rc, out = apply_variant(ctx, "I6.wan", lambda c: rigcfg.i_lldp(c, wan_advertise=True))
    after_apply(ctx)
    t.rec("I6.wan-apply", "PASS" if rc == 0 else "FAIL", f"R-LINK-14 {ctx.node}: apply with wan.lldp.advertise: true: rc={rc} {out[-160:]}")
    if rc == 0:
        lldp_check_files(ctx, "wan", wan_emits=True)
        fs = findings(doctor(d), "lldp.wan")
        t.rec("I6.wan-warning", "PASS" if any(f.get("level") == "warn" and f.get("alert") == "AL-LINK-1" for f in fs) else "FAIL", f"R-LINK-14, AL-LINK-1: doctor lldp.wan is a warning while the WAN advertises: {[(f.get('level'), f.get('alert')) for f in fs]}")
        ok, o = emits_on("ens18", EMIT_WAIT_S)
        t.rec("I6.wan-emits", "PASS" if ok else "FAIL", f"R-LINK-14 {ctx.node}: with its own advertise the WAN sends {lldp_frames(o)} LLDP frame(s) on ens18 within {EMIT_WAIT_S} s: {o.strip()[-100:]!r}")
    rc = apply_base(ctx, "I6.off")
    after_apply(ctx)
    files = network_files(net_dump())
    left = [nm for nm, f in files.items() if lldp_flags(f["text"])[0] or lldp_flags(f["text"])[1]]
    fs = findings(doctor(d), "lldp.wan")
    t.rec("I6.removed", "PASS" if rc == 0 and not left and not fs else "FAIL", f"R-LINK-14 {ctx.node}: the baseline again: rc={rc}, files with LLDP lines {left}, lldp.wan findings {len(fs)}")


# ------------------------------------------------------------------ I2: the pair CA (R-API-18..22, AL-API-1)
CA_DIR = "/etc/dmz/ha"
CA_KEY, CA_CRT = f"{CA_DIR}/api-ca.key", f"{CA_DIR}/api-ca.crt"


def i2_ca(ctx):
    """hosta makes the CA with openssl (P-256, path length 0, 10 years, as pairca.New) and both nodes hold the same files with the modes of R-API-18. The maker is `ha peer setup`
    (bed V20): the rig nodes have no ssh between them."""
    t, me = ctx.t, ctx.node
    if me == "hosta":
        if L.sh("command -v openssl")[0] != 0:
            W.kv_put(ctx, "i2.ca", {"skip": "openssl is not installed on hosta"})
            t.skip("I2.pair-ca", "openssl is not installed on hosta: the rig cannot make the CA")
            return
        os.makedirs(I_DIR, exist_ok=True)
        L.sh(f"rm -f {I_DIR}/ca.key {I_DIR}/ca.crt")
        rc, out = L.sh(f"openssl ecparam -name prime256v1 -genkey -noout -out {I_DIR}/ca.key && "
                       f"openssl req -x509 -new -key {I_DIR}/ca.key -sha256 -days 3650 -subj '/CN=dmzd pair CA rig-ha/O=dmzd' "
                       f"-addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign,digitalSignature' -out {I_DIR}/ca.crt")
        if rc:
            W.kv_put(ctx, "i2.ca", {"skip": f"openssl failed: {out[-100:]}"})
            t.rec("I2.pair-ca", "FAIL", f"openssl could not make the CA: {out[-160:]}")
            return
        W.kv_put(ctx, "i2.ca", {"crt": open(f"{I_DIR}/ca.crt").read(), "key": open(f"{I_DIR}/ca.key").read()})
        t.skip("I2.ca-maker", "R-API-18: the CA is made by `dmzctl ha peer setup` or `ha add`, which need ssh between the nodes; the rig makes it with openssl and proves everything that uses it (bed V20 proves the maker)")
    doc = W.kv_get(ctx, "i2.ca", 120) or {}
    if doc.get("skip") or not doc.get("crt"):
        t.skip("I2.pair-ca", doc.get("skip") or "no CA from hosta")
        ctx.data["noca"] = True
        return
    os.makedirs(CA_DIR, mode=0o700, exist_ok=True)
    write_file(CA_KEY, doc["key"], 0o600)
    write_file(CA_CRT, doc["crt"], 0o644)
    sha = L.sh(f"sha256sum {CA_CRT} | cut -c1-16")[1].strip()
    modes = L.sh(f"stat -c %a {CA_KEY} {CA_CRT}")[1].split()
    W.kv_put(ctx, f"i2.sha.{me}", sha)
    peer = W.kv_get(ctx, f"i2.sha.{W.other(me)}", 90)
    t.rec("I2.pair-ca", "PASS" if modes == ["600", "644"] and peer == sha else "FAIL", f"R-API-18 {me}: {CA_KEY} 0600 and {CA_CRT} 0644 ({modes}), the same CA on both nodes (sha {sha}, the peer's {peer})")


def i2_serve(ctx):
    """Both nodes: dmzd serve on the node's own LAN address issues the API certificate from the CA (R-API-20); its names, validity and issuer are read back by `dmzctl ha ca status`."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if ctx.data.get("noca"):
        return
    up = start_daemon(ctx)
    ok, st = L.eventually(lambda: (lambda s: (s["by_ca"], s))(ca_status(d.dmzctl(["ha", "ca", "status"])[1])), within=45, every=3)
    rc, text = d.dmzctl(["ha", "ca", "status"])
    s = ca_status(text)
    base = ctx.data["base"]
    own = base["lan"]["address"].split("/")[0]
    want = [own, base["ha"]["vip"]["lan"].split("/")[0], base["ha"]["interface"]["address"].split("/")[0], base["hostname"], "dmzd"]
    never = [] if SA else [L.ip_of(me), L.VIP_WAN]
    nok, why = cert_names_judge(s["names"], want, never)
    t.rec("I2.node-cert", "PASS" if up and s["by_ca"] and nok else "FAIL", f"R-API-19, R-API-20 {me}: daemon up={up}; the API certificate is issued by the pair CA={s['by_ca']}; {why}")
    t.rec("I2.expiry", "PASS" if s["by_ca"] and s["days"] is not None and 300 <= s["days"] <= 400 and s["ca"] else "FAIL",
          f"R-API-20, AL-API-1 {me}: `dmzctl ha ca status` reports the certificate's end {s['until']} ({s['days']} days; 397 days at issue, renewed 30 days before the end) and the CA's {s['ca']}")
    rc, show = d.dmzctl(["ha", "ca", "show"])
    t.rec("I2.ca-show", "PASS" if rc == 0 and show.strip() == open(CA_CRT).read().strip() and "PRIVATE" not in show else "FAIL", f"R-API-22 {me}: `dmzctl ha ca show` prints the CA certificate and no key: rc={rc}")
    W.kv_put(ctx, f"i2.up.{me}", "1" if up and s["by_ca"] else "0")


def i2_vip(ctx):
    """The node that holds the VIP serves its certificate on the VIP (a TLS server with the issued certificate): the VIP is a name of the certificate (R-API-19)."""
    t, me = ctx.t, ctx.node
    if ctx.data.get("noca") or me != "hosta":
        return
    ok, out = L.systemd_run(VIP_UNIT, f"openssl s_server -accept {VIP}:{API_PORT} -cert /etc/dmz/api.crt -key /etc/dmz/api.key -www")
    t.rec("I2.vip-server", "PASS" if ok else "FAIL", f"hosta ({ha_state()}): a TLS server with the issued certificate on the VIP {VIP}:{API_PORT}: {out[-80:]}")


def i2_curl(ctx):
    """cli1: a client with only the CA file verifies each node's own address and the VIP; without the file the same handshake is refused (R-API-21, R-API-22)."""
    t = ctx.t
    if ctx.node != "cli1":
        return
    doc = W.kv_get(ctx, "i2.ca", 60) or {}
    if not doc.get("crt"):
        t.skip("I2.verify", doc.get("skip") or "no CA published")
        return
    write_file(f"{I_DIR}/https.py", HTTPS)
    write_file(f"{I_DIR}/pair-ca.pem", doc["crt"], 0o644)
    ca = f"{I_DIR}/pair-ca.pem"
    for tag, ip in (("hosta", REAL["hosta"]), ("hostb", REAL["hostb"]), ("vip", VIP)):
        if tag != "vip" and W.kv_get(ctx, f"i2.up.{tag}", 60) != "1":
            t.rec(f"I2.verify.{tag}", "FAIL", f"the daemon of {tag} did not come up with a certificate from the CA")
            continue
        kind, val = tls(ctx, ip, ca)
        t.rec(f"I2.verify.{tag}", "PASS" if kind == "OK" and ip in val else "FAIL", f"R-API-21, R-API-22: the LAN client verifies {ip}:{API_PORT} against the CA file alone: {kind} {val}")
    kind, val = tls(ctx, REAL["hosta"], "-")
    t.rec("I2.refused-without-ca", "PASS" if kind == "FAIL" and "CERTIFICATE_VERIFY_FAILED" in str(val) else "FAIL", f"R-API-22: without the CA file the same handshake is refused: {kind} {str(val)[:100]}")


def i2_end(ctx):
    L.stop_unit(VIP_UNIT)


# ------------------------------------------------------------------ I4: `ha sync push`, the shared token, dmz_sync_status (R-CLI-87, R-API-23, R-AI-10; vip pair)
def i4_skip(ctx):
    for tid in ("I2.peer-ca", "I4.sync-push", "I4.token-common", "I4.mcp-sync-status"):
        ctx.t.skip(tid, "rig-sa: the admin-overlay link of the pair is made by hand only for the vip pair (phase N11 does the same and skips here); the push, the shared token and the CA-verified peer sync are judged on rig-1")
    stop_daemon(ctx)                                   # what I2 left: the daemon, the CA and the issued certificate
    L.sh(f"rm -f {CA_KEY} {CA_CRT} /etc/dmz/api.crt /etc/dmz/api.key /etc/dmz/api-tokens.json")


def noca(ctx):
    return ctx.data.get("noca")


def i4_iface(ctx):
    """The overlay interface on both nodes (admin: without a peer), as N11; each publishes its WireGuard public key."""
    t, me = ctx.t, ctx.node
    if noca(ctx):
        return
    stop_daemon(ctx)
    rc, out = ctx.dut.apply(N.n11_cfg(ctx.data["base"]), "I4.iface")
    pub = L.sh("wg show wgadm-lan public-key")[1].strip() if rc == 0 else ""
    t.rec("I4.iface", "PASS" if rc == 0 and len(pub) == 44 else "FAIL", f"R-OVL-3 {me}: apply with admin: and no peer rc={rc}, public key {'present' if len(pub) == 44 else 'missing'}: {out[-120:] if rc else ''}")
    W.kv_put(ctx, f"i4.pub.{me}", pub if len(pub) == 44 else "")
    start_daemon(ctx)


def i4_token(ctx):
    """Each node makes the `peer` token the other will use (a per-node credential, R-API-23: never replicated)."""
    t, me = ctx.t, ctx.node
    if noca(ctx):
        return
    other = W.other(me)
    cp = subprocess.run([os.path.join(L.HOME_DIR, "bin", "dmzd"), "token", "create", f"peer-{other}", "peer"], capture_output=True, text=True, env=L.rig_env())
    t.rec("I4.peer-token", "PASS" if cp.returncode == 0 and cp.stdout.strip() else "FAIL", f"R-SEC-47 {me}: dmzd token create peer-{other} peer rc={cp.returncode}")
    W.kv_put(ctx, f"i4.tok.{me}", cp.stdout.strip() if cp.returncode == 0 else "")


def i4_link(ctx):
    """admin.peer on both nodes with a WRONG certificate pin: the peer's certificate is accepted only because it chains to the pair CA and names the overlay address (R-API-21)."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if noca(ctx):
        return
    other = W.other(me)
    key, tok = W.kv_get(ctx, f"i4.pub.{other}", 90), W.kv_get(ctx, f"i4.tok.{other}", 90)
    selfip, peerip = N.n11_overlay(me)
    if not (key and tok):
        t.rec("I4.link", "FAIL", f"{me}: the peer published no key or token")
        return
    write_file(N.N11_TOKEN_FILE, tok + "\n", 0o600)
    stop_daemon(ctx)
    peer = {"key": key, "endpoint": REAL[other], "pin": WRONG_PIN}
    rc, out = d.apply(N.n11_cfg(ctx.data["base"], peer), "I4.link")
    up = rc == 0 and start_daemon(ctx)
    conn = L.eventually(lambda: N.n11_tcp_ok(peerip, API_PORT), within=60, every=3)
    t.rec("I4.link", "PASS" if rc == 0 and up and conn else "FAIL", f"R-OVL-6 {me}: admin.peer applied rc={rc}, daemon up={up}, tcp [{peerip}]:{API_PORT} connects={bool(conn)}")

    def reach():
        st, j = N.api("GET", "/v1/sync/status", timeout=30)
        return st == 200 and isinstance(j, dict) and "in_sync" in j, (st, j)
    ok, res = L.eventually(reach, within=90, every=5)
    t.rec("I2.peer-ca", "PASS" if ok else "FAIL", f"R-API-21 {me}: the peer sync reaches the other node although admin.peer.api_cert_sha256 is wrong (zeros): its certificate chains to the pair CA and names {peerip}: {str(res)[:160]}")


def redact(text, token):
    """A harness log line never holds the token (or a bearer value)."""
    text = (text or "").replace(token, "[token]") if token else (text or "")
    return re.sub(r"(?i)bearer\s+\S+", "Bearer [token]", text)


def mcp_status(ctx, ip, token):
    """cli1: dmz-mcp's dmz_sync_status against the node at ip (the plan token, the CA file) -> the report, or None with the exit code and the raw output (truncated, token
    redacted) in the job log. Run 1073: the rig build did not ship dmz-mcp (dmzd_build.CMDS), so rc was 127 and every report None."""
    exe = os.path.join(L.HOME_DIR, "bin", "dmz-mcp")
    if not os.path.exists(exe):
        print(f"mcp_status: {exe} does not exist (the rig's dmzd build ships dmz-mcp from this commit on)", flush=True)
        return None
    write_file(f"{I_DIR}/mcp.token", token + "\n", 0o600)
    write_file(f"{I_DIR}/mcp.json", json.dumps({"url": f"https://{ip}:{API_PORT}", "token_file": f"{I_DIR}/mcp.token", "ca_file": f"{I_DIR}/pair-ca.pem"}), 0o600)
    rc, out = L.sh(f"DMZ_MCP_CONFIG={I_DIR}/mcp.json {exe}", ns=NS, input=mcp_requests(), timeout=90)
    r = mcp_report(out)
    if r is None:
        print(f"mcp_status: no report from dmz-mcp at {ip}: rc={rc}, output {redact(out, token)[:1500]!r}", flush=True)
    return r


def i4_baseline(ctx):
    """hosta makes the plan token that is common to the pair (R-API-23); cli1 reads dmz_sync_status through it (R-AI-10): both nodes agree."""
    t, me = ctx.t, ctx.node
    if noca(ctx):
        return
    if me == "hosta":
        cp = subprocess.run([os.path.join(L.HOME_DIR, "bin", "dmzd"), "token", "create", "i4-common", "plan"], capture_output=True, text=True, env=L.rig_env())
        W.kv_put(ctx, "i4.common", cp.stdout.strip() if cp.returncode == 0 else "")
        t.rec("I4.token-made", "PASS" if cp.returncode == 0 else "FAIL", f"R-API-23 hosta: dmzd token create i4-common plan rc={cp.returncode}")
    elif me == "cli1":
        tok = W.kv_get(ctx, "i4.common", 90)
        r = mcp_status(ctx, REAL["hosta"], tok) if tok else None
        ok = bool(r and r.get("ha") and (r.get("peer") or {}).get("reachable") and (r.get("drift") or {}).get("in_sync"))
        t.rec("I4.mcp-baseline", "PASS" if ok else "FAIL", f"R-AI-10: dmz_sync_status at the primary before any change: ha, peer reachable and in sync: {json.dumps(r)[:240] if r else r}")


def i4_change(ctx):
    """hosta: a local change to a shared section (monitor.nflog_rate), the daemon stopped around the apply (as N11)."""
    t, me = ctx.t, ctx.node
    if noca(ctx) or me != "hosta":
        return
    stop_daemon(ctx)
    old = ctx.dut.mutate("I4.local", lambda c: c.setdefault("monitor", {}).update(nflog_rate=150), tags="firewall")
    up = start_daemon(ctx)
    t.rec("I4.local-change", "PASS" if old is not None and up else "FAIL", f"R-CLI-87: hosta changed monitor.nflog_rate to 150 (a shared section); daemon up={up}")


def i4_drift(ctx):
    """cli1: dmz_sync_status shows the drift and says the fix is a push on the primary, never an edit of the standby (R-AI-10)."""
    t = ctx.t
    if noca(ctx) or ctx.node != "cli1":
        return
    tok = W.kv_get(ctx, "i4.common", 30)
    r = mcp_status(ctx, REAL["hosta"], tok) if tok else None
    dr = (r or {}).get("drift") or {}
    reading = " ".join((r or {}).get("reading") or [])
    ok = bool(r) and dr.get("in_sync") is False and "monitor" in (dr.get("sections_differ") or [])
    t.rec("I4.mcp-drift", "PASS" if ok and "dmzctl ha sync push" in reading else "FAIL",
          f"R-AI-10: after the change dmz_sync_status says in_sync=false, sections {dr.get('sections_differ')}, and the reading names `dmzctl ha sync push`: {reading[:200]!r}")


def i4_push(ctx):
    t, d, me = ctx.t, ctx.dut, ctx.node
    if noca(ctx) or me != "hosta":
        return
    rc, out = d.dmzctl(["ha", "sync", "push"], timeout=700)
    w = push_words(out)
    t.rec("I4.sync-push", "PASS" if rc == 0 and w == "pushed" else "FAIL", f"R-CLI-87 hosta (primary): dmzctl ha sync push rc={rc}, {w}: {out[-260:]}")
    ctx.data["pushed"] = rc == 0 and w == "pushed"


def i4_standby(ctx):
    """The second push has nothing to do (R-CLI-87); a push from the standby warns on stderr and, the sections now equal, has nothing to do either."""
    t, d, me = ctx.t, ctx.dut, ctx.node
    if noca(ctx):
        return
    if me == "hostb":
        cp = subprocess.run(L.dmzctl_argv() + ["ha", "sync", "push"], capture_output=True, text=True, env=L.rig_env(), cwd=L.HOME_DIR, timeout=300)
        w = push_words(cp.stdout)
        t.rec("I4.standby-warns", "PASS" if standby_warned(cp.stderr) and cp.returncode == 0 and w in ("nothing", "planned") else "FAIL",
              f"R-CLI-87, Q-HA-38 hostb ({ha_state()}): a push from the standby warns (stderr {cp.stderr.strip()[:120]!r}) and does not refuse: rc={cp.returncode}, {w}")
    else:
        rc, out = d.dmzctl(["ha", "sync", "push"], timeout=300)
        t.rec("I4.push-twice", "PASS" if rc == 0 and push_words(out) == "nothing" else "FAIL", f"R-CLI-87 hosta: the second push has nothing to do: rc={rc} {out[-120:]}")


def i4_verify(ctx):
    """Both nodes' shared sections match (digests over the unix socket), and the monitor key is on hostb's disk; cli1: dmz_sync_status says in sync again."""
    t, me = ctx.t, ctx.node
    if noca(ctx):
        return
    if me == "cli1":
        tok = W.kv_get(ctx, "i4.common", 30)
        r = mcp_status(ctx, REAL["hosta"], tok) if tok else None
        t.rec("I4.mcp-in-sync", "PASS" if r and (r.get("drift") or {}).get("in_sync") is True else "FAIL", f"R-AI-10: dmz_sync_status after the push: in_sync {((r or {}).get('drift') or {}).get('in_sync')}")
        return
    L.eventually(lambda: N.n11_digest(), within=30, every=2)
    dg = N.n11_digest()
    W.kv_put(ctx, f"i4.digest.{me}", dg or "")
    peer = W.kv_get(ctx, f"i4.digest.{W.other(me)}", 90)
    on_disk = "nflog_rate: 150" in L.sh("cat /etc/dmz/dmzd.yml /etc/dmz/gateway.yml 2>/dev/null")[1]
    t.rec("I4.shared-match", "PASS" if dg and dg == peer and on_disk else "FAIL", f"R-CLI-87 {me}: shared digest {str(dg)[:12]} equals the peer's {str(peer)[:12]}; nflog_rate 150 on disk: {on_disk}")
    if os.path.exists("/etc/dmz/node.yml"):     # Q-CFG-12, R-CFG-62: on a box with the two files each zone's dhcp is in dmzd.yml, none in node.yml
        where = dhcp_placement(L.sh("cat /etc/dmz/node.yml")[1], L.sh("cat /etc/dmz/dmzd.yml")[1])
        t.rec("I4.dhcp-shared", "PASS" if where["node"] == [] and where["shared"] else "FAIL",
              f"R-CFG-62 {me}: zones with dhcp in dmzd.yml {where['shared']}, in node.yml {where['node']} (want none)")


def dhcp_placement(node_text, shared_text):
    """Q-CFG-12: the zones whose dhcp is in node.yml (lan entries) and in dmzd.yml (zones.<name>.dhcp)."""
    import yaml
    try:
        node, shared = yaml.safe_load(node_text) or {}, yaml.safe_load(shared_text) or {}
    except yaml.YAMLError:
        return {"node": ["unreadable"], "shared": []}
    lan = node.get("lan") or []
    if isinstance(lan, dict):
        lan = [lan]
    in_node = [str(z.get("name", i)) for i, z in enumerate(lan) if isinstance(z, dict) and "dhcp" in z]
    zones = shared.get("zones") or {}
    in_shared = sorted(str(k) for k, v in zones.items() if isinstance(v, dict) and "dhcp" in v) if isinstance(zones, dict) else []
    return {"node": in_node, "shared": in_shared}


def i4_token_common(ctx):
    """R-API-23: the plan token made on the primary was pulled by the standby (replicated=true) and works on both nodes; a wrong token is refused on both."""
    t, me = ctx.t, ctx.node
    if noca(ctx):
        return
    if me == "hostb":
        def got():
            return tokens_replicated(L.sh("cat /etc/dmz/api-tokens.json")[1], "i4-common")
        if not got():
            N.api("POST", "/v1/keys/sync", timeout=60)
        ok, secs = W.wait_for(got, 90, 3)
        t.rec("I4.token-replicated", "PASS" if ok else "FAIL", f"R-API-23 hostb: the token i4-common is in its token file with replicated=true {secs:.0f} s after it was made on the primary")
        W.kv_put(ctx, "i4.replicated", "1" if ok else "0")
    elif me == "cli1":
        W.kv_get(ctx, "i4.replicated", 150)
        tok = W.kv_get(ctx, "i4.common", 30)
        for tag in ("hosta", "hostb"):
            kind, val = tls(ctx, REAL[tag], f"{I_DIR}/pair-ca.pem", "/v1/version", tok or "-")
            t.rec(f"I4.token-works.{tag}", "PASS" if (kind, val) == ("STATUS", 200) else "FAIL", f"R-API-23: the token made on the primary on {REAL[tag]}: {kind} {val}")
        kind, val = tls(ctx, REAL["hostb"], f"{I_DIR}/pair-ca.pem", "/v1/version", "wrong-token")
        t.rec("I4.token-wrong", "PASS" if (kind, val) == ("STATUS", 401) else "FAIL", f"R-API-23: a wrong token on the standby: {kind} {val}")


def i4_end(ctx):
    """Both nodes: no daemon, no overlay, no peer or common token, the pair's baseline config again."""
    t, me = ctx.t, ctx.node
    if me == "cli1":
        L.sh(f"rm -f {I_DIR}/mcp.json {I_DIR}/mcp.token")
        return
    stop_daemon(ctx)
    L.sh(f"rm -rf /etc/dmz/peer /etc/dmz/admin /var/lib/dmz/ha-sync.json /etc/dmz/api-tokens.json {CA_KEY} {CA_CRT}; rm -f /etc/dmz/api.crt /etc/dmz/api.key")
    rc = apply_base(ctx, "I4.restore")
    after_apply(ctx)
    rc2, out, dt = ctx.dut.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("I4.restored", "PASS" if rc == 0 and rc2 == 0 and m and m.group(1) == "0" else "FAIL", f"{me}: no overlay, token or CA is left; the baseline config is back and a further apply changes nothing (changed={m.group(1) if m else '?'})")


def i_final(ctx):
    L.stop_unit(KA_UNIT)
    L.stop_unit(LISTEN_UNIT)
    L.stop_unit(VIP_UNIT)
    if ctx.node != "cli1":
        stop_daemon(ctx)
    ctx.t.rec("final.services", "PASS", f"{ctx.node}: the phase's daemons and test units are stopped; the cleanup jobs roll the nodes back")


# ------------------------------------------------------------------ the phase
def blocks(sa=None):
    sa = SA if sa is None else sa
    B_ = []
    if sa:
        B_ += [Block("sw0", {"hostb": W.sw0, "cliw": W.sw0}, timeout=300),
               G("fixture", {"cliw": W.w_fixture}, 300),
               G("apply", {"hosta": i_apply, "hostb": i_apply, "cliw": W.w_prep}, 1500),
               G("sw1", {"hosta": W.d_sw1, "hostb": W.d_sw1, "cliw": W.w_sw1}, 600),
               G("clients", {"cli1": N.n_clients}, 420),
               G("settle", {"hosta": N.settle("I.pre"), "hostb": N.settle("I.pre")}, 420)]
    else:
        B_ += [Block("gate0", {"cliw": N.gate0}, timeout=60),
               G("apply", {"hosta": i_apply, "hostb": i_apply, "cliw": B.w_prep}, 1500),
               G("haup", {"hosta": N.n_haup, "hostb": N.n_haup}, 300),
               G("clients", {"cli1": N.n_clients}, 420)]
    B_ += [
        G("i1-guard", pair(i1_guard), 300),
        G("i1-client", {"cli1": i1_client}, 60),
        G("i1-leak", {"hosta": i1_leak}, 300),
        G("i1-mcast", {"hosta": i1_mcast, "cli1": i1_mcast}, 240),
        G("i1-standby", {"hostb": i1_standby}, 60),
        G("i1-fo", pair(i1_fo), 300),
        G("i1-back", {"hosta": N.settle("I1.back"), "hostb": N.settle("I1.back")}, 420),
        G("i1-back-check", {"hosta": i1_back_check}, 120),
        G("i1-end", {"cli1": i1_end}, 60),
        G("i3-before", pair(i3_before), 60),
        G("i3-send", {"cli1": i3_send}, 120),
        G("i3-client", pair(i3_client), 180),
        G("i3-relay-send", {"cli1": i3_relay_send}, 60),
        G("i3-relay", pair(i3_relay), 180),
        G("i3-clean", pair(i3_clean), 60),
        G("i5-on", pair(i5_on), 900),
        G("i5-probe", {"cli1": i5_probe, "cliw": i5_probe}, 120),
        G("i5-off", pair(i5_off), 900),
        G("i5-probe-off", {"cli1": i5_probe_off}, 60),
        G("i6-lan", pair(i6_lan), 900),
        G("i6-wan", pair(i6_wan), 900),
        G("i2-ca", pair(i2_ca), 240),
        G("i2-serve", pair(i2_serve), 240),
        G("i2-vip", {"hosta": i2_vip}, 60),
        G("i2-curl", {"cli1": i2_curl}, 180),
        G("i2-end", {"hosta": i2_end}, 60)]
    if sa:
        B_ += [G("i4-skip", pair(i4_skip), 30)]
    else:
        B_ += [
            G("i4-iface", pair(i4_iface), 900),
            G("i4-token", pair(i4_token), 120),
            G("i4-link", pair(i4_link), 900),
            G("i4-baseline", {"hosta": i4_baseline, "cli1": i4_baseline}, 180),
            G("i4-change", {"hosta": i4_change}, 900),
            G("i4-drift", {"cli1": i4_drift}, 180),
            G("i4-push", {"hosta": i4_push}, 900),
            G("i4-standby", pair(i4_standby), 420),
            G("i4-verify", {"hosta": i4_verify, "hostb": i4_verify, "cli1": i4_verify}, 240),
            G("i4-token-common", {"hostb": i4_token_common, "cli1": i4_token_common}, 300),
            G("i4-end", {"hosta": i4_end, "hostb": i4_end, "cli1": i4_end}, 900)]
    B_ += [G("final", {"hosta": i_final, "hostb": i_final, "cli1": i_final}, 120)]
    if sa:
        for b in B_:
            b.funcs = {k: f for k, f in b.funcs.items() if k not in ("hostc", "cli2")}
    return B_


def cleanup(node, t):
    """The DUTs stop the phase's daemons and units, then roll back; cli1 stops its units and gives the NIC back; cliw changed nothing."""
    if node in ("hosta", "hostb"):
        for u in (LISTEN_UNIT, VIP_UNIT):
            L.stop_unit(u)
        L.sh("pkill -x dmzd; rm -f /run/dmz/dmzd.sock; rm -rf /etc/dmz/peer")
        L.sh("systemctl start keepalived 2>/dev/null")
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli1":
        L.stop_unit(KA_UNIT)
        L.sh(f"rm -rf {I_DIR}")
        c = L.Client(node, t)
        c.teardown_ns()
        t.run("cleanup.restored", c.restored)
    else:
        if rigprofile.PROFILE == "sa":
            L.sh(f"{sys.executable} {os.path.dirname(os.path.abspath(__file__))}/ispfix.py teardown; ip link del swm0 2>/dev/null; ip netns del ispt 2>/dev/null")
        t.skip("cleanup", "cliw keeps the coordinator until the last phase")
    return t.done()
