#!/usr/bin/env python3
"""Phase T: the single-node lane (DMZ_RIG_PROFILE=single, workflow rig-single-suite.yml), ids `T.<id>`.

    hostc   the DUT, standalone (rig-2's firewall), configured by rigcfg.single(): `api` in lan_to_local (R-API-8), lease names registered in DNS
    cli2    the LAN-side client (owner, 2026-11-13: "cli2: single node client / tf lan client"): ens19 on isonet2 with its own 192.168.88.21/24, so it reaches the
            DUT's LAN address 192.168.88.1 and the management API on tcp/8443 without any transport change; the API calls and the Terraform run are cli2's
    clic    the coordinator and the WAN-side simulator ("clic is the coordinator for hostc"; it runs the coordinator as the role cliw): on hostc's WAN side (ens18,
            the control network) it probes what the WAN must not or must see (the API port closed, the Terraform-changed WAN service); it has no LAN address

Why a lane of its own: the suites of rig-1/rig-2 set DMZ_APPLY_VARS and stay in process, and no LAN client could reach the API listener. The blocks:

    pending-clear   hostc: a pending apply left by an earlier run is rolled back (a starting daemon does it)
    apply, lan      hostc applies rigcfg.single; cli2 has 192.168.88.21/24 on ens19 and reaches the DUT's LAN address; clic reaches the DUT's WAN address
    daemon-path     A-1, R-APPLY-49..53: apply, confirm, rollback through the daemon (suite_a.b_daemon_path, reused as it is; ids AP.*)
    s8-names        S-8, R-DNSN-12: a LAN client leased with the host names wpad, isatap and localhost gets a lease but no DNS name; a control name resolves
    serve           hostc: `dmzd serve --listen 192.168.88.1:8443` with read, plan and apply tokens; the certificate pin and tokens go to cli2 (a lab transfer)
    api             cli2, from the LAN (clic, from the WAN side, checks the port is closed): T.API.* the listener answers (R-API-8) and is not on the WAN; S-2 (R-SEC-39, R-SEC-40) refusals by scope;
                    S-5 (R-SEC-35) 413 on a body over 4 MiB; S-10 (R-SEC-36) a slow header is cut, an oversized header refused
    tf              cli2, Terraform FROM the LAN against https://192.168.88.1:8443 (provider endpoint, token, cert_sha256): base apply, an empty second plan,
                    a WAN service taken away and given back (cli2 publishes each apply; clic probes the WAN address and records the effect), a refused
                    document changes nothing, destroy forgets (ids T.TF.*)
    audit           S-11 (R-SEC-37, R-SEC-30): the audit log names what cli2 did (the 413, the 401, the 403, the key-export refusal at level alert), leaves out
                    a successful GET /v1/version, and holds no token secret

Not here: S-13 (secret files, R-SEC-38) needs an HA or peer configuration to have a secret file to read, and S-6's boot hold has its own scenario; both stay
Go tests until a lane config carries them.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import time

import rigcfg
import suite_a as A
import suitelib as L
from suitelib import Block

PARTNERS = {"hostc": "cli2", "cli2": "hostc", "clic": "hostc"}
LAN_IF = "ens19"
CLI2_LAN = "192.168.88.21/24"        # cli2's own address on isonet2 (rig network.json), outside the DUT's DHCP pool
DUT_LAN = "192.168.88.1"
DUT_WAN = L.ip_of("hostc")
API_PORT = 8443
DOM = "iso2.test"
API_DIR = f"{L.STATE}/api"
TOKENS, CERT, KEY, AUDIT = f"{API_DIR}/tokens.json", f"{API_DIR}/api.crt", f"{API_DIR}/api.key", f"{API_DIR}/audit.log"
TF_DIR = f"{L.STATE}/tf-lane"
BODY_LIMIT = 4194304               # R-SEC-35
HOSTILE = ("wpad", "isatap", "localhost")      # R-DNSN-12
SCOPES = ("read", "plan", "apply")
_DAEMON = {"proc": None}


def kv_put(ctx, key, value, tries=8):
    for _ in range(tries):
        try:
            ctx.sy.put(key, value)
            return True
        except OSError:
            time.sleep(3)
    return False


# ------------------------------------------------------------------ the HTTPS client (cli2)
def _tls(pin, timeout):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE                      # the certificate is self-signed: it is pinned by its SHA-256 instead (what the provider does)
    s = socket.create_connection((DUT_LAN, API_PORT), timeout=timeout)
    ss = c.wrap_socket(s)
    if pin and hashlib.sha256(ss.getpeercert(binary_form=True)).hexdigest() != pin:
        ss.close()
        raise ssl.SSLError("the certificate does not match the pin")
    return ss


def _parse(raw):
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    m = re.match(r"HTTP/1\.[01] (\d+)", lines[0]) if lines and lines[0] else None
    return (int(m.group(1)) if m else None), rest.decode(errors="replace")


def call(pin, method, path, token=None, body=b"", headers=None, timeout=30):
    """-> (status, body text); status None when no HTTP answer came back (the connection was cut). The whole request is sent, then the answer is read
    to the end: the server reads a body before it refuses it (the audit middleware does), so nothing is reset in between."""
    ss = _tls(pin, timeout)
    try:
        h = [f"{method} {path} HTTP/1.1", f"Host: {DUT_LAN}:{API_PORT}", "Connection: close", f"Content-Length: {len(body)}"]
        if token:
            h.append(f"Authorization: Bearer {token}")
        h += [f"{k}: {v}" for k, v in (headers or {}).items()]
        try:
            ss.sendall(("\r\n".join(h) + "\r\n\r\n").encode() + body)
        except (OSError, ssl.SSLError):
            pass                                        # refused early (a header over the limit): read what the server said
        raw = b""
        try:
            while True:
                d = ss.recv(65536)
                if not d:
                    break
                raw += d
        except (OSError, ssl.SSLError):
            pass
        return _parse(raw)
    finally:
        ss.close()


def jload(text):
    try:
        return json.loads(text)
    except ValueError:
        i = text.find("{")                              # a chunked body: the JSON object is inside the framing
        try:
            return json.loads(text[i:text.rindex("}") + 1]) if i >= 0 else None
        except ValueError:
            return None


def creds(ctx):
    """-> (pin, {scope: token}) from the coordinator, or None (and a FAIL) when hostc never published them."""
    pin = ctx.sy.get("lane.pin", timeout=120)
    toks = {s: ctx.sy.get(f"lane.tok.{s}", timeout=30) for s in SCOPES}
    if not pin or not all(toks.values()):
        ctx.t.rec("API.creds", "FAIL", "hostc published no certificate pin or tokens (the serve block failed)")
        return None
    return pin, toks


# ------------------------------------------------------------------ hostc
def _stop_daemon():
    p = _DAEMON.get("proc")
    if p:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
        _DAEMON["proc"] = None
    L.sh("pkill -x dmzd 2>/dev/null; rm -f /run/dmz/dmzd.sock")


def d_apply(ctx):
    t = ctx.t
    d = ctx.dut = L.DUT(ctx.node, t)
    if not d.prepare():
        ctx.broken = True
        return
    macs = {n: L.nic_mac(n) for n in ("ens18", "ens19")}
    cfg = ctx.data["base"] = rigcfg.single(ctx.node, macs)
    rc, _ = d.apply(cfg, "apply")
    if rc:
        ctx.broken = True
        return
    rc, out, dt = d.ansible()
    m = re.search(r"changed=(\d+)", out)
    t.rec("C2", "PASS" if rc == 0 and m and m.group(1) == "0" else "FAIL", f"second apply rc={rc} changed={m.group(1) if m else '?'} in {dt:.0f}s")


def d_serve(ctx):
    """R-API-3, R-API-8: the network listener on the LAN address, a self-signed certificate, tokens of the three scopes the lane's tests need."""
    t, d = ctx.t, ctx.dut
    shutil.rmtree(API_DIR, ignore_errors=True)
    os.makedirs(API_DIR, mode=0o700)
    _stop_daemon()
    dmzd = os.path.join(L.HOME_DIR, "bin", "dmzd")
    secrets = {}
    for scope in SCOPES:
        cp = subprocess.run([dmzd, "token", "--tokens", TOKENS, "create", f"lane-{scope}", scope], capture_output=True, text=True)
        secrets[scope] = cp.stdout.strip()
        if cp.returncode or not secrets[scope]:
            t.rec(f"API.token.{scope}", "FAIL", f"dmzd token create: rc={cp.returncode}: {cp.stderr.strip()[-160:]}")
            return
    ctx.data["lane.secrets"] = list(secrets.values())          # the audit block checks that none of them is in the log
    t.rec("API.tokens", "PASS", f"tokens of the scopes {', '.join(SCOPES)} created (the secrets are never printed)")
    env = L.rig_env()
    env["DMZ_CTL"] = os.path.join(L.HOME_DIR, "bin", "dmzctl")      # R-CLI-38: the daemon's expiry loop runs the staged dmzctl
    _DAEMON["proc"] = subprocess.Popen([dmzd, "serve", "--no-resolv-conf", "--config", d.cfg_path, "--listen", f"{DUT_LAN}:{API_PORT}", "--tokens", TOKENS,
                                        "--cert", CERT, "--key", KEY, "--audit", AUDIT], cwd=L.HOME_DIR, env=env,
                                       stdout=subprocess.DEVNULL, stderr=open("/tmp/dmzd-lane.log", "w"))
    up = L.eventually(lambda: os.path.exists("/run/dmz/dmzd.sock") and L.tcp_probe(DUT_LAN, API_PORT) == "open", within=30, every=1)
    t.rec("API.serve", "PASS" if up else "FAIL", f"dmzd serve --listen {DUT_LAN}:{API_PORT} is up" if up else "the listener did not come up (/tmp/dmzd-lane.log)")
    if not up:
        return
    pem = open(CERT).read()
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest() if m else ""
    ok = bool(pin) and all(kv_put(ctx, f"lane.tok.{s}", secrets[s]) for s in SCOPES) and kv_put(ctx, "lane.pin", pin)
    t.rec("API.publish", "PASS" if ok else "FAIL", "the certificate pin and the tokens went to cli2 through the coordinator (a lab transfer; the tokens die with this run)" if ok else "could not publish the pin")


def d_expiry(ctx):
    """R-CLI-38: `monitor on --for 1m` is reverted by the daemon's expiry loop (it looks every 30 s and runs `dmzctl expire run`), no admin action."""
    t, d = ctx.t, ctx.dut
    if not os.path.exists("/run/dmz/dmzd.sock"):
        t.skip("EXP.skipped", "the daemon is not running (the serve block did not come up)")
        return
    rc, out = d.dmzctl(["monitor", "on", "--for", "1m"])
    t.rec("EXP.on", "PASS" if rc == 0 and "reverts to the configured value" in out else "FAIL", f"monitor on --for 1m: rc={rc} {out[-160:]}")
    rc, st = d.dmzctl(["monitor", "status"])
    t.rec("EXP.pending", "PASS" if "expires in" in st else "FAIL", f"monitor status shows the pending expiry: {st.splitlines()[:3]}")
    rc, lst = d.dmzctl(["expire", "list"])
    t.rec("EXP.list", "PASS" if "monitor" in lst else "FAIL", f"expire list: {lst[-120:]}")
    t0 = time.time()
    ok = L.eventually(lambda: "monitor mode   off" in d.dmzctl(["monitor", "status"])[1], within=180, every=5)
    t.rec("EXP.reverted", "PASS" if ok else "FAIL", f"the daemon reverted monitor mode {time.time() - t0:.0f} s after the deadline window began (1 m + up to 30 s)")
    rc, lst = d.dmzctl(["expire", "list"])
    t.rec("EXP.cleared", "PASS" if "no expiry pending" in lst else "FAIL", f"the record is gone: {lst[-80:]}")
    try:
        log = open("/tmp/dmzd-lane.log").read()
    except OSError:
        log = ""
    t.rec("EXP.logged", "PASS" if "expiry of monitor monitor" in log and "reverted" in log else "FAIL", "the daemon's log says what it reverted")


def unix_get(path, sock="/run/dmz/dmzd.sock", timeout=10):
    """GET over the daemon's unix socket -> (status, body)."""
    import http.client

    class C(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(sock)

    c = C("dmzd", timeout=timeout)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.read().decode("utf-8", "replace")


def d_metrics(ctx):
    """R-ALERT-8, R-TIME-13: the daemon's /metrics on the box: it runs, chrony is read (the lane's config has a time section), the managed services are listed, and no BGP, OSPF
    or guard metric appears on a box that has none of them."""
    t = ctx.t
    if not os.path.exists("/run/dmz/dmzd.sock"):
        t.skip("MET.skipped", "the daemon is not running")
        return
    try:
        st, body = unix_get("/metrics")
    except OSError as ex:
        t.rec("MET.get", "FAIL", f"GET /metrics: {ex}")
        return
    t.rec("MET.get", "PASS" if st == 200 else "FAIL", f"GET /metrics -> {st}, {len(body)} bytes")
    lines = {ln.split(" ")[0]: ln for ln in body.splitlines() if ln and not ln.startswith("#")}
    t.rec("MET.up", "PASS" if lines.get("dmz_up") == "dmz_up 1" else "FAIL", "dmz_up 1")
    t.rec("MET.chrony", "PASS" if lines.get("dmz_chrony_up") == "dmz_chrony_up 1" and "dmz_chrony_synchronised" in lines else "FAIL",
          f"chrony is read: {lines.get('dmz_chrony_up')} {lines.get('dmz_chrony_synchronised')} {lines.get('dmz_chrony_stratum')}")
    t.rec("MET.services", "PASS" if any(k.startswith("dmz_service_active{") for k in lines) else "FAIL", "the managed services are listed")
    stray = [k for k in lines if k.startswith(("dmz_bgp_", "dmz_ospf_", "dmz_ha_guard_"))]
    t.rec("MET.no-stray", "PASS" if not stray else "FAIL", f"a standalone box without BGP or OSPF exports none of their metrics: {stray[:3]}")


def d_audit(ctx):
    """S-11, R-SEC-37 and R-SEC-30: what cli2 did is in the audit log, with the levels and the omissions the requirement names, and no secret."""
    t = ctx.t
    try:
        text = open(AUDIT).read()
    except OSError:
        t.rec("S11.log", "FAIL", f"no audit log at {AUDIT}")
        return
    rows = []
    for ln in text.splitlines():
        try:
            rows.append(json.loads(ln))
        except ValueError:
            t.rec("S11.json", "FAIL", f"a line that is not JSON: {ln[:80]!r}")
    client = CLI2_LAN.split("/")[0]

    def has(**kw):
        return [r for r in rows if all(str(r.get(k)).startswith(str(v)) for k, v in kw.items())]

    big = has(path="/v1/validate", status=413)
    t.rec("S11.413", "PASS" if big and big[0].get("source", "").startswith(client) else "FAIL",
          f"the refused 4 MiB body is audited with its source: {big[:1]}")
    r401 = has(status=401)
    t.rec("S11.401", "PASS" if r401 and r401[0].get("level") == "warn" and r401[0].get("source", "").startswith(client) else "FAIL", f"a request with no token is audited at level warn with its source: {r401[:1]}")
    r403 = has(path="/v1/apply", status=403)
    t.rec("S11.403", "PASS" if r403 and r403[0].get("level") == "warn" else "FAIL", f"the refused apply (R-SEC-39) is audited at level warn, by token name: {r403[:1]}")
    ke = has(path="/v1/keys/tunnels", status=403)
    t.rec("S11.alert", "PASS" if ke and ke[0].get("level") == "alert" else "FAIL", f"the refused key export is audited at level alert: {ke[:1]}")
    t.rec("S11.version-omitted", "PASS" if not has(path="/v1/version", status=200) else "FAIL", "a successful GET /v1/version is not recorded")
    leaked = [i for i, s in enumerate(ctx.data.get("lane.secrets", [])) if s and s in text]
    t.rec("S11.no-secret", "PASS" if not leaked else "FAIL", "no token secret is in the audit log" if not leaked else f"{len(leaked)} token secret(s) found in the audit log")
    _stop_daemon()
    shutil.rmtree(API_DIR, ignore_errors=True)


# ------------------------------------------------------------------ cli2 (the LAN client) and clic (the WAN side)
def c_lan(ctx):
    t = ctx.t
    L.sh(f"ip link set {LAN_IF} up; ip addr replace {CLI2_LAN} dev {LAN_IF}")
    ok = L.eventually(lambda: L.ping_stats(DUT_LAN, 3)[1] == 3, within=60, every=3)
    t.rec("LAN.gw", "PASS" if ok else "FAIL", f"cli2 ({CLI2_LAN} on {LAN_IF}) pings the DUT's LAN address {DUT_LAN}")


def w_lan(ctx):
    """clic, on hostc's WAN side (the control network): the DUT's WAN address answers."""
    ctx.t.rec("LAN.wan-side", "PASS" if L.eventually(lambda: L.ping_stats(DUT_WAN, 3)[1] == 3, within=60, every=3) else "FAIL",
              f"clic pings the DUT's WAN address {DUT_WAN} on the control network")


def w_api(ctx):
    """R-API-8, from clic on the WAN side: the listener is bound to the LAN address, so the WAN address does not answer on it."""
    ctx.t.rec("API.wan-closed", "PASS" if L.tcp_probe(DUT_WAN, API_PORT) != "open" else "FAIL",
              f"R-API-8: tcp/{API_PORT} on the WAN address {DUT_WAN} is not open from clic: {L.tcp_probe(DUT_WAN, API_PORT)}")


def c_names(ctx):
    """S-8, R-DNSN-12: the names a LAN client may not claim."""
    import dhcpc
    t = ctx.t
    held = []
    try:
        ctl = "lanectl"
        got, _ = L.lease_retry(LAN_IF, dhcpc.random_mac(), hostname=ctl, total=60)
        held.append(got)
        ok = L.eventually(lambda: L.dig(DUT_LAN, f"{ctl}.{DOM}")[0] == "NOERROR" and [a[-1] for a in L.dig(DUT_LAN, f"{ctl}.{DOM}")[2]] == [got.ip], within=30, every=2)
        t.rec("S8.control", "PASS" if ok else "FAIL", f"a lease named {ctl} ({got.ip}) is registered: {ctl}.{DOM} resolves to it")
        for name in HOSTILE:
            try:
                ls, _ = L.lease_retry(LAN_IF, dhcpc.random_mac(), hostname=name, total=30)
            except dhcpc.DhcpError as ex:
                t.rec(f"S8.{name}.lease", "FAIL", f"the client with the host name {name} got no lease: {ex}")
                continue
            held.append(ls)
            t.rec(f"S8.{name}.lease", "PASS", f"the client with the host name {name} still gets a lease ({ls.ip}): only the name is refused")
            time.sleep(8)                                # past the names daemon's count check, so a registered name would be answering by now
            st, fl, ans, rc, raw = L.dig(DUT_LAN, f"{name}.{DOM}")
            t.rec(f"S8.{name}.refused", "PASS" if st == "NXDOMAIN" and not ans else "FAIL", f"R-DNSN-12: {name}.{DOM} is not answered ({st} {[a[-1] for a in ans]})")
    finally:
        for ls in held:
            try:
                dhcpc.release(ls)
            except (OSError, dhcpc.DhcpError):
                pass


def c_api(ctx):
    t = ctx.t
    c = creds(ctx)
    if not c:
        return
    pin, tok = c
    # R-API-8: the LAN reaches the listener; the WAN address does not
    st, body = call(pin, "GET", "/v1/version", tok["read"])
    v = jload(body) or {}
    t.rec("API.reach", "PASS" if st == 200 and v.get("version") else "FAIL", f"R-API-8: GET /v1/version from cli2 over TLS (pinned certificate) with a read token: {st} {v.get('version')}")
    st, body = call(pin, "GET", "/v1/status")
    t.rec("API.no-token", "PASS" if st == 401 else "FAIL", f"R-API-2: a request without a token is refused: {st}")
    try:
        call("0" * 64, "GET", "/v1/version", tok["read"])
        t.rec("API.pin", "FAIL", "a wrong certificate pin was accepted by the client check")
    except ssl.SSLError:
        t.rec("API.pin", "PASS", "a wrong certificate pin is refused by the client (the pin is what makes the self-signed certificate safe)")
    st, body = call(pin, "GET", "/v1/status", tok["read"])
    j = jload(body) or {}
    t.rec("API.status", "PASS" if st == 200 and j.get("pending") is None else "FAIL", f"GET /v1/status with a read token: {st}, pending apply: {j.get('pending')}")

    # S-2, R-SEC-39: a document that changes a protected key is refused below admin, naming the key; R-SEC-40: key export needs the peer scope
    doc = open(os.path.join(L.ROOT, "reference", "examples", "gateway-6in4.yml"), "rb").read().decode()
    req = json.dumps({"document": doc}).encode()
    for scope in ("read", "apply"):
        st, body = call(pin, "POST", "/v1/apply", tok[scope], req, {"Content-Type": "application/json"})
        j = jload(body) or {}
        # a read token never reaches the document check: the scope gate refuses it first (403, no key list); an apply token reaches it and is told which key needs admin
        named = scope == "read" or ("wan.ipv6.tunnel.update.password_file" in body and j.get("needs") == "admin")
        t.rec(f"S2.apply.{scope}", "PASS" if st == 403 and named else "FAIL",
              f"R-SEC-39: a {scope} token applying a document that changes a *_file key: {st}, needs {j.get('needs')}, keys {j.get('keys')}")
    st, body = call(pin, "GET", "/v1/status", tok["read"])
    t.rec("S2.nothing-pending", "PASS" if st == 200 and (jload(body) or {}).get("pending") is None else "FAIL", "the refused applies left nothing pending on the DUT")
    st, body = call(pin, "GET", "/v1/keys/tunnels", tok["apply"])
    t.rec("S2.keys", "PASS" if st == 403 else "FAIL", f"R-SEC-40: an apply token cannot export tunnel keys: {st}")

    # S-5, R-SEC-35: a body over 4 MiB is refused with 413 and the limit, never cut
    st, body = call(pin, "POST", "/v1/validate", tok["plan"], b" " * (BODY_LIMIT + 1), timeout=60)
    j = jload(body) or {}
    t.rec("S5.413", "PASS" if st == 413 and j.get("limit") == BODY_LIMIT else "FAIL", f"R-SEC-35: POST /v1/validate with a body of {BODY_LIMIT + 1} bytes: {st}, limit {j.get('limit')}")
    st, body = call(pin, "POST", "/v1/validate", tok["plan"], doc.encode())
    t.rec("S5.small", "PASS" if st == 200 and (jload(body) or {}).get("valid") is not None else "FAIL", f"a small body is still answered: {st}")

    # S-10, R-SEC-36: ReadHeaderTimeout 10 s, MaxHeaderBytes 64 KiB
    ss = _tls(pin, 30)
    t0 = time.time()
    try:
        ss.sendall(f"GET /v1/version HTTP/1.1\r\nHost: {DUT_LAN}\r\n".encode())       # the header never ends
        ss.settimeout(30)
        try:
            first = ss.recv(512)
        except (OSError, ssl.SSLError):
            first = b""
    finally:
        secs = time.time() - t0
        ss.close()
    t.rec("S10.slow-header", "PASS" if 5 <= secs <= 20 else "FAIL", f"R-SEC-36: a header that never ends is cut after {secs:.1f} s (limit 10 s, window 5 to 20): {first[:40]!r}")
    st, body = call(pin, "GET", "/v1/version", tok["read"], headers={"X-Pad": "a" * 70000})
    t.rec("S10.big-header", "PASS" if st != 200 else "FAIL", f"R-SEC-36: a request with 70000 bytes in one header is not served (431 expected, or cut): {st}")


def w_tf(ctx):
    """clic, on the WAN side: after each apply cli2 publishes, tcp/22 on the WAN address is dropped (the service taken away) or not (given back)."""
    for tid, probe_dropped in (("drop", True), ("back", False)):
        got = ctx.sy.get(f"lane.tf.{tid}", timeout=700)
        if got != "applied":
            ctx.t.rec(f"TF.{tid}.effect", "FAIL", f"cli2 did not report an applied change ({got!r}): nothing to probe")
            continue
        ok = L.eventually(lambda: (L.tcp_probe(DUT_WAN, 22) == "dropped") == probe_dropped, within=30, every=2)
        ctx.t.rec(f"TF.{tid}.effect", "PASS" if ok else "FAIL", f"tcp/22 on the WAN address, probed from clic, is {'dropped' if probe_dropped else 'no longer dropped'}: {L.tcp_probe(DUT_WAN, 22)}")


# --- Terraform from the LAN
TF_MAIN = """terraform {
  required_providers { dmz = { source = "firewallers/dmz" } }
}
provider "dmz" {}
variable "wan_services" {
  type    = list(string)
  default = ["icmp", "ssh"]
}
locals {
  base = yamldecode(file("${path.module}/base.yml"))
  doc  = merge(local.base, { firewall = merge(local.base.firewall, { wan_to_local = var.wan_services }) })
}
resource "dmz_config" "gw" {
  document       = yamlencode(local.doc)
  window_minutes = 5
}
output "plan_hash" { value = dmz_config.gw.plan_hash }
data "dmz_status" "box" {}
output "version" { value = data.dmz_status.box.version }
"""
TF_RC = """provider_installation {
  dev_overrides { "registry.opentofu.org/firewallers/dmz" = "/usr/bin" }
  direct {}
}
"""


def _tf(args, env_extra, timeout=400):
    env = dict(os.environ, TF_CLI_CONFIG_FILE=f"{TF_DIR}/tofurc", TF_IN_AUTOMATION="1", TF_INPUT="0", TF_DATA_DIR=f"{TF_DIR}/.data", NO_COLOR="1", **env_extra)
    try:
        cp = subprocess.run(["tofu", *args], cwd=TF_DIR, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


def c_tf(ctx):
    """R-API-8 and Q-API-1: the Terraform provider run FROM the LAN against the DUT's API, with a token and the certificate pin in the environment (never in a file)."""
    import yaml
    t = ctx.t
    c = creds(ctx)
    if not c:
        return
    pin, tok = c
    if not shutil.which("tofu"):
        rc, out = L.sh(["pacman", "-S", "--needed", "--noconfirm", "opentofu"], timeout=600)
    t.rec("TF.tool", "PASS" if shutil.which("tofu") else "FAIL", "tofu is on cli2" if shutil.which("tofu") else "no tofu on cli2: pacman could not install opentofu")
    prov = os.path.exists("/usr/bin/terraform-provider-dmz")
    t.rec("TF.provider", "PASS" if prov else "FAIL", "terraform-provider-dmz is installed on cli2 from the build tarball" if prov else "no /usr/bin/terraform-provider-dmz: the build did not make it")
    if not shutil.which("tofu") or not prov:
        return
    st, base = call(pin, "GET", "/v1/config", tok["read"])
    t.rec("TF.base-fetch", "PASS" if st == 200 and "schema_version" in base else "FAIL", f"the DUT's document read through the API with a read token: {st}")
    if st != 200:
        return
    shutil.rmtree(TF_DIR, ignore_errors=True)
    os.makedirs(TF_DIR)
    for name, text in (("main.tf", TF_MAIN), ("tofurc", TF_RC), ("base.yml", base)):
        with open(f"{TF_DIR}/{name}", "w") as fh:
            fh.write(text)
    env = {"DMZ_ENDPOINT": f"https://{DUT_LAN}:{API_PORT}", "DMZ_TOKEN": tok["apply"], "DMZ_CERT_SHA256": pin}
    var = lambda services: ["-var", "wan_services=" + json.dumps(services)]       # noqa: E731
    want = yaml.safe_load(base)
    try:
        # no `tofu init`: with a development override the provider is not in a registry and init says so (suite_a, run 222)
        rc, out = _tf(["apply", "-auto-approve", "-input=false", *var(["icmp", "ssh"])], env)
        t.rec("TF.base-apply", "PASS" if rc == 0 and "Apply complete" in out else "FAIL", f"tofu apply of the box's own document through https://{DUT_LAN}:{API_PORT}: rc={rc}: {out[-300:]}")
        rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *var(["icmp", "ssh"])], env)
        t.rec("TF.idempotent", "PASS" if rc == 0 else "FAIL", f"a second plan has no changes (exit 0): rc={rc}: {out[-200:]}")
        if rc:
            return
        # a WAN service taken away: plan shows it, apply makes it, the probe from clic sees it, and the way back
        for tid, services, probe_dropped in (("drop", ["icmp"], True), ("back", ["icmp", "ssh"], False)):
            rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *var(services)], env)
            t.rec(f"TF.{tid}.plan", "PASS" if rc == 2 and "wan_to_local" in out else "FAIL", f"plan shows the change (exit 2, mentions wan_to_local): rc={rc}: {out[-240:]}")
            rc, out = _tf(["apply", "-auto-approve", "-input=false", *var(services)], env)
            t.rec(f"TF.{tid}.apply", "PASS" if rc == 0 and "Apply complete" in out else "FAIL", f"tofu apply wan_to_local={services}: rc={rc}: {out[-300:]}")
            kv_put(ctx, f"lane.tf.{tid}", "applied" if rc == 0 else "failed")        # clic probes the WAN side now (w_tf)
            rc, out = _tf(["plan", "-detailed-exitcode", "-input=false", *var(services)], env)
            t.rec(f"TF.{tid}.settled", "PASS" if rc == 0 else "FAIL", f"nothing left to change after the apply: rc={rc}")
        # a document the box refuses is refused at plan time and changes nothing
        st, before = call(pin, "GET", "/v1/config", tok["read"])
        rc, out = _tf(["plan", "-input=false", *var(["icmp", "telnet"])], env)
        t.rec("TF.bad.plan", "PASS" if rc != 0 else "FAIL", f"a document with an unknown service is refused at plan time: rc={rc}: {out[-240:]}")
        rc, out = _tf(["apply", "-auto-approve", "-input=false", *var(["icmp", "telnet"])], env)
        st, after = call(pin, "GET", "/v1/config", tok["read"])
        t.rec("TF.bad.apply", "PASS" if rc != 0 and after == before else "FAIL", f"the refused apply changed nothing on the box: rc={rc}, document unchanged={after == before}")
        # destroy forgets the resource; the box keeps its document, which is the base one again
        rc, out = _tf(["destroy", "-auto-approve", "-input=false", *var(["icmp", "ssh"])], env)
        st, final = call(pin, "GET", "/v1/config", tok["read"])
        same = st == 200 and yaml.safe_load(final) == want
        t.rec("TF.destroy", "PASS" if rc == 0 and same else "FAIL", f"tofu destroy forgets the resource, the box keeps the base document: rc={rc}, same as at the start={same}: {out[-160:]}")
    finally:
        shutil.rmtree(TF_DIR, ignore_errors=True)


def d_tf_release(ctx):
    """R-CLI-57, Q-WEB-7: the Terraform block above put hostc under Terraform for good; prove the marker, then release the node (the designed way back: `dmzctl unmanage`
    on the node as root) so the rest of the lane and the next suite can edit it locally."""
    t = ctx.t
    marked = os.path.exists("/var/lib/dmz/managed")
    t.rec("TF.managed", "PASS" if marked else "FAIL", "the first dmz_config apply through the API wrote /var/lib/dmz/managed (R-CLI-57)")
    if marked:
        rc, out = A._dmzctl_daemon(["unmanage", "--yes"])   # the staged dmzctl, called directly (ctx.dut may be None in a block)
        gone = not os.path.exists("/var/lib/dmz/managed")
        t.rec("TF.release", "PASS" if rc == 0 and gone else "FAIL", f"dmzctl unmanage --yes releases the box: rc={rc}, marker gone={gone}: {out[-160:]}")


def blocks():
    B = []
    B.append(Block("pending-clear", {"hostc": A.d_pending_clear}, timeout=300))
    B.append(Block("apply", {"hostc": d_apply}, timeout=1500))
    B.append(Block("lan", {"cli2": c_lan, "clic": w_lan}, timeout=300))
    B.append(Block("s8-names", {"cli2": c_names}, timeout=400))
    B.append(Block("daemon-path", {"hostc": A.b_daemon_path}, timeout=600))
    B.append(Block("serve", {"hostc": d_serve}, timeout=300))
    B.append(Block("expiry", {"hostc": d_expiry}, timeout=400))
    B.append(Block("metrics", {"hostc": d_metrics}, timeout=120))
    B.append(Block("api", {"cli2": c_api, "clic": w_api}, timeout=400))
    B.append(Block("tf", {"cli2": c_tf, "clic": w_tf}, timeout=1500))
    B.append(Block("tf-release", {"hostc": d_tf_release}, timeout=120))
    B.append(Block("audit", {"hostc": d_audit}, timeout=120))
    return B


def cleanup(node, t):
    """Put the node back: hostc stops the daemon and rolls the firewall back; cli2 drops the Terraform directory and keeps its own isonet2 address; clic has nothing to undo."""
    if node == "hostc":
        _stop_daemon()
        shutil.rmtree(API_DIR, ignore_errors=True)
        if os.path.exists("/var/lib/dmz/managed"):       # a lane that stopped early must not leave the node Terraform-managed (R-CLI-57)
            L.DUT(node, t).dmzctl(["unmanage", "--yes"])
        if os.path.exists(L.ROLLBACK):
            L.DUT(node, t).rollback()
        else:
            t.skip("cleanup", "no rollback script: nothing was applied")
    elif node == "cli2":
        shutil.rmtree(TF_DIR, ignore_errors=True)
        L.sh(f"ip addr replace {CLI2_LAN} dev {LAN_IF}")        # cli2's own address, as network.json lists it
        t.rec("cleanup.restored", "PASS" if CLI2_LAN.split("/")[0] in L.sh(f"ip -4 addr show dev {LAN_IF}")[1] else "FAIL", f"{CLI2_LAN} is on {LAN_IF}")
    else:
        t.skip("cleanup", "clic changed nothing")
    return t.done()
