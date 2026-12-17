#!/usr/bin/env python3
"""Shared helpers for the rig suite (tests/rig/suite.py). Stdlib plus PyYAML (ansible needs it anyway).

    Tests      records `TEST <phase>.<id> <PASS|FAIL|SKIP|ERROR> [node] detail` lines and a SUMMARY
    Sync       barriers and a key/value store on the coordinator (cliw), see coord.py
    probes     tcp_probe, tcp_banner, http_json, udp_echo, ping_stats ... optionally inside a netns
    dig, nping thin wrappers that return parsed facts
    DUT        prepare / apply / mutate / teardown on a firewall node, with the dead-man timer
    Client     the `lan` namespace on cli1/cli2: move the NIC in, lease, services, restore
"""
import contextlib
import errno
import http.client
import glob
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "..", ".."))
STATE = "/var/lib/dmz-rig"
BACKUP = f"{STATE}/backup"
ROLLBACK = f"{STATE}/rollback.sh"
TIMER = "rig-deadman"
DEADMAN_MIN = 40       # re-armed at every block, so a node that drops off the network is restored within this
NETNS = "lan"
GUEST_NS = "guest"       # phase V, zones: the guest VLAN device (its parent stays in `lan`)

sys.path.insert(0, HERE)
import rigprofile  # noqa: E402
import rigtime  # noqa: E402

NET = rigprofile.load_net()      # the main rig, or the profile DMZ_RIG_PROFILE names (the sa rig)


def ip_of(node, nic="ens18"):
    return NET["nodes"][node][nic].split("/")[0]


COORD_HOST = ip_of("cliw")
GATEWAY = NET["client_net"]["gateway"]
SPARES = NET["client_net"]["spares"]
VIP_WAN = NET["client_net"]["ha_vip"].split("/")[0]
SEEN_FAIL = ("FAIL", "ERROR")


def diag_private(t, label, cmds, ns=None):
    """Evidence for a failed check goes to Loki, not to the job log: the repository and its Actions logs are public, Loki is private.
    Each command's output is written to the node's journal as syslog identifier `rig-diag` (the node ships its journal to Loki), one line per
    output line, prefixed `[label]`. The job log only gets a PASS line (not a check) that says where to look:
    {rig="dmz", syslog_identifier="rig-diag"} |= "[label]"."""
    for c in cmds:
        rc, out = sh(c, ns=ns, timeout=30) if ns else sh(c, timeout=30)
        text = f"$ {c} (rc={rc})\n{(out or '').strip()[-6000:]}"
        sh("logger -t rig-diag", input="".join(f"[{label}] {ln}\n" for ln in text.splitlines()))
    t.rec(f"diag.{label}", "PASS", f'diagnostics, not a check: kept private, in Loki: {{rig="dmz", syslog_identifier="rig-diag"}} |= "[{label}]"')


def sh(cmd, timeout=120, ns=None, env=None, input=None):
    """(rc, combined output). Strings run in a shell; with ns the command runs inside that netns."""
    if ns:
        cmd = ["ip", "netns", "exec", ns, "sh", "-c", cmd] if isinstance(cmd, str) else ["ip", "netns", "exec", ns] + cmd
        shell = False
    else:
        shell = isinstance(cmd, str)
    try:
        cp = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=timeout, env=env, input=input)
    except subprocess.TimeoutExpired as ex:
        return 124, f"timeout after {timeout}s: {(ex.stdout or b'')[-300:]}"
    except FileNotFoundError as ex:
        return 127, str(ex)
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


# ------------------------------------------------------------------ results
class Tests:
    def __init__(self, phase, node):
        self.phase, self.node = phase, node
        self.results = []
        self._lock = threading.Lock()

    def rec(self, tid, res, detail=""):
        with self._lock:
            self.results.append((tid, res))
        print(f"TEST {self.phase}.{tid} {res} [{self.node}] {detail}".rstrip(), flush=True)
        return res == "PASS"

    def run(self, tid, fn, *a, **kw):
        """fn returns bool, (bool, detail), or ('SKIP', why); an exception is an ERROR."""
        try:
            r = fn(*a, **kw)
        except Exception as ex:                                # noqa: BLE001
            return self.rec(tid, "ERROR", f"{type(ex).__name__}: {ex}")
        if isinstance(r, tuple):
            ok, detail = r
        else:
            ok, detail = r, ""
        if ok == "SKIP":
            return self.rec(tid, "SKIP", detail)
        return self.rec(tid, "PASS" if ok else "FAIL", detail)

    def skip(self, tid, why):
        return self.rec(tid, "SKIP", why)

    def done(self):
        bad = [t for t, r in self.results if r in SEEN_FAIL]
        print(f"SUMMARY {self.phase} {self.node} pass={sum(r == 'PASS' for _, r in self.results)} "
              f"fail={len(bad)} skip={sum(r == 'SKIP' for _, r in self.results)} failed=[{', '.join(bad)}]",
              flush=True)
        return 1 if bad else 0


# --------------------------------------------------------------------- sync
class Sync:
    def __init__(self, phase, node, nodes, tests, host=None, timeout=420):
        self.phase, self.node, self.nodes, self.t = phase, node, list(nodes), tests
        self.host, self.timeout = host or COORD_HOST, timeout

    def _call(self, req, timeout=None):
        sys.path.insert(0, HERE)
        import coord
        req = dict(req, phase=self.phase)
        last = None
        for attempt in range(30):                       # the coordinator may be restarting: ~90 s of patience
            try:
                return coord.call(self.host, req, timeout=(timeout or self.timeout) + 15)
            except ConnectionRefusedError as ex:
                last = ex
                time.sleep(3)
        raise last

    def barrier(self, name, timeout=None, nodes=None):
        """Wait at a barrier. The coordinator's barrier is idempotent: asking again for a barrier that has already been released answers ok at once,
        so a lost reply (the sa-a nodes lost releases in runs 62 and 84, and the barrier then failed the job) is retried, not failed. A real
        'missing' answer is final."""
        total = float(timeout or self.timeout)
        started = time.time()
        self.barrier_began = started                     # when this node began to wait: a lost release makes it pass later than its partners (run 288, SW8)
        deadline = started + total
        r, last = None, None
        while True:
            # Short polls, not one long wait: a node whose reply is lost (a conntrack flush on a standby whose management network is also its WAN side dropped the coordinator's replies
            # and the one long poll hung for 4 minutes: run 162) asks again within seconds. The coordinator keeps who arrived, so a repeated question is safe and a barrier that has been released
            # answers ok at once. Only the end of the whole window is final.
            window = max(1.0, min(30.0, deadline - time.time()))
            try:
                r = self._call({"op": "barrier", "name": name, "who": self.node, "nodes": list(nodes or self.nodes),
                                "timeout": window}, window)
            except Exception as ex:                            # noqa: BLE001
                last = ex
                if time.time() - started > total + 120:
                    self.t.rec(f"sync.{name}", "ERROR", f"coordinator: {type(last).__name__}: {last} (after retries)")
                    return False
                time.sleep(3)
                continue
            if r.get("ok") or time.time() >= deadline:
                break
        if not r.get("ok"):
            self.t.rec(f"sync.{name}", "ERROR", f"barrier timed out, missing {r.get('missing')}")
            return False
        if r.get("dead"):
            print(f"sync {name}: continuing without {r['dead']} (they stopped early)", flush=True)
        return True

    def put(self, k, v):
        self._call({"op": "put", "k": k, "v": v}, 30)

    def get(self, k, timeout=180):
        """Wait for a key in short polls (see barrier): a lost reply is asked again within seconds, only the end of the whole window is final."""
        deadline = time.time() + timeout
        while True:
            window = max(1.0, min(30.0, deadline - time.time()))
            try:
                r = self._call({"op": "get", "k": k, "timeout": window}, window)
            except Exception:                                  # noqa: BLE001
                if time.time() >= deadline:
                    raise
                time.sleep(3)
                continue
            if r.get("ok"):
                return r.get("v")
            if time.time() >= deadline:
                return None

    def dead(self):
        self.stop_heartbeat()
        try:
            self._call({"op": "dead", "who": self.node}, 15)
        except Exception:                                      # noqa: BLE001
            pass

    def start_heartbeat(self, every=10):
        """Tell the coordinator we are alive; if we go silent it stops waiting for us."""
        self._hb = True

        def loop():
            while self._hb:
                try:
                    self._call({"op": "hb", "who": self.node}, 15)
                except Exception:                              # noqa: BLE001
                    pass
                time.sleep(every)

        threading.Thread(target=loop, daemon=True).start()

    def stop_heartbeat(self):
        self._hb = False


class Block:
    def __init__(self, name, funcs, timeout=300):
        self.name, self.funcs, self.timeout = name, funcs, timeout


class Ctx:
    """Everything a block function needs about this node and its partners."""

    def __init__(self, phase, node, tests, sync, partners):
        self.phase, self.node, self.t, self.sy = phase, node, tests, sync
        self.partners = partners            # {"hosta": "cli1", "cli1": "hosta", ...}
        self.dut = None
        self.cli = None
        self.broken = False
        self.data = {}
        self.threads = []

    @property
    def partner(self):
        return self.partners.get(self.node)


# ----------------------------------------------------------------- netns IO
@contextlib.contextmanager
def in_ns(name):
    """Run the block with this thread in a named network namespace (None = leave as is)."""
    if not name:
        yield
        return
    saved = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    fd = os.open(f"/run/netns/{name}", os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(saved, os.CLONE_NEWNET)
        os.close(fd)
        os.close(saved)


def _bind(s, src):
    if src:
        s.bind((src, 0))


def tcp_probe(ip, port, timeout=3.0, ns=None, src=None):
    """'open', 'refused' (a RST came back), 'dropped' (silence), or 'error:<errno>'."""
    with in_ns(ns):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            _bind(s, src)
            s.connect((ip, port))
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except (socket.timeout, TimeoutError):
            return "dropped"
        except OSError as ex:
            if ex.errno == errno.ECONNREFUSED:
                return "refused"
            if ex.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
                return "unreachable"
            return f"error:{ex.errno}"
        finally:
            s.close()


def tcp_banner(ip, port, timeout=4.0, ns=None, src=None):
    with in_ns(ns):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            _bind(s, src)
            s.connect((ip, port))
            return s.recv(256).decode(errors="replace").strip()
        except OSError:
            return None
        finally:
            s.close()


def eventually(fn, within=30, every=2):
    """Call fn() until it returns something truthy (or a (truthy, text) pair whose first element is) or `within` seconds pass; return the last
    result. For a state that a change settles into (an address, a rule, a resolver after a reload): one sample right after the change is a
    race, and run 172 (F7) and run 175 (N2.public) each lost a job to one (docs/ci/TEST-STREAMLINING-NOTES.md item 11)."""
    end = time.time() + within
    while True:
        r = fn()
        ok = r[0] if isinstance(r, tuple) else r
        if ok or time.time() >= end:
            return r
        time.sleep(every)


def wait_converged(dut, within=120, every=5, sleep=time.sleep, now=time.time):
    """A-4d / R-API-9: poll `dmzctl converged` (the daemon's one readiness answer: no apply waits, the plan against the host is empty, HA is MASTER or BACKUP)
    until it says yes or `within` seconds pass. Returns (True, text) when converged, (False, the last reasons) when not, and (None, text) when the daemon or the
    command is not there (an older build, no daemon): the caller falls back to its own polling. This is the pattern for moving a suite off per-check polling,
    one suite at a time; m_ha in suite_m.py is the first user."""
    end = now() + within
    while True:
        rc, out = dut.dmzctl(["converged"], timeout=30)
        if rc == 0:
            return True, out
        if rc != 1 or out.startswith("dmzctl:"):    # rc 1 with reasons starts "not converged:"; a failure (no daemon, unknown command, timeout rc 124) does not
            return None, out
        if now() >= end:
            return False, out
        sleep(every)


def http_json(ip, port, timeout=5.0, ns=None, src=None, path="/"):
    """GET and parse the coordinator-style JSON answer; None when it did not work."""
    with in_ns(ns):
        try:
            c = http.client.HTTPConnection(ip, port, timeout=timeout, source_address=(src, 0) if src else None)
            c.request("GET", path)
            r = c.getresponse()
            return json.loads(r.read().decode())
        except (OSError, ValueError, http.client.HTTPException):
            return None


def udp_echo(ip, port, payload=b"rig", timeout=2.0, ns=None, src=None, tries=2):
    with in_ns(ns):
        for _ in range(tries):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            try:
                _bind(s, src)
                s.sendto(payload, (ip, port))
                return s.recv(2048).decode(errors="replace")
            except OSError:
                continue
            finally:
                s.close()
    return None


def ping_stats(ip, count=3, interval=0.2, ns=None, wait=1, src=None, size=None):
    """(sent, received) from ping."""
    cmd = f"ping -n -q -c {count} -i {interval} -W {wait}" + (f" -I {src}" if src else "") + \
          (f" -s {size}" if size else "") + f" {ip}"
    rc, out = sh(cmd, timeout=count * (interval + wait) + 15, ns=ns)
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", out)
    return (int(m.group(1)), int(m.group(2))) if m else (count, 0)


def nping(args, ns=None, timeout=40):
    """Run nping, return (sent, received, output)."""
    rc, out = sh(f"nping {args}", timeout=timeout, ns=ns)
    m = re.search(r"Raw packets sent: (\d+).*Rcvd: (\d+)", out)
    return (int(m.group(1)), int(m.group(2)), out) if m else (0, 0, out)


def without_limiter(text):
    """`dmzctl doctor --json` text without the `ha.rolerate` findings (AL-HA-30), the exit code recomputed from what is left: 2 for a defect, 1 for a warning, else 0.
    Text that is not the report comes back as it was. Used where `dmzctl ha rate-reset` is refused (a VIP pair, Q-HA-29) and the limiter tripped on the apply's own keepalived restart."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return text
    if not isinstance(doc, dict):
        return text
    kept = [f for f in doc.get("findings") or [] if not (isinstance(f, dict) and f.get("check") == "ha.rolerate")]
    levels = {f.get("level") for f in kept if isinstance(f, dict)}
    doc["findings"] = kept
    doc["exit"] = 2 if "defect" in levels else 1 if "warning" in levels else 0
    return json.dumps(doc)


def dig(server, name, qtype="A", opts="", ns=None, timeout=12):
    """(status, flags, answers, rc, raw). status is the rcode name, or 'TIMEOUT'."""
    rc, out = sh(f"dig +time=3 +tries=2 {opts} @{server} {name} {qtype}", timeout=timeout, ns=ns)
    m = re.search(r"status: (\w+)", out)
    fl = re.search(r"flags: ([a-z ]+);", out)
    ans = [ln.split() for ln in out.splitlines() if ln and not ln.startswith((";", "<")) and len(ln.split()) >= 5]
    return (m.group(1) if m else "TIMEOUT", fl.group(1).split() if fl else [], ans, rc, out)


def dig_until(server, name, qtype="A", opts="", ns=None, timeout=12, wait=40, ok=("NOERROR",), _dig=None, _sleep=None):
    """dig until the status is one of `ok`, for at most `wait` seconds: the first recursive query after the resolver was
    (re)started waits on a cold cache and can take longer than one dig (run 260: I2 and D1.dns timed out on the first query
    after a Knot Resolver start, the same names passed seconds later). Returns dig's tuple of the last try plus the seconds
    it took as a sixth item."""
    _dig = _dig or dig
    _sleep = _sleep or time.sleep
    t0 = time.time()
    while True:
        r = _dig(server, name, qtype, opts=opts, ns=ns, timeout=timeout)
        if r[0] in ok or time.time() - t0 >= wait:
            return (*r, round(time.time() - t0, 1))
        _sleep(2)


# ---------------------------------------------------------------- utilities
def default_routes():
    """Every IPv4 default route, as (gateway, dev), in the kernel's order."""
    rc, out = sh("ip -j -4 route show default")
    try:
        return [(r.get("gateway"), r.get("dev")) for r in json.loads(out)]
    except (ValueError, TypeError):
        return []


def default_route(prefer=None):
    """The first default route, or the one via PREFER when there is one. Run 949: after rig-sa's G rollback the installer's catch-all
    20-ethernet.network had leased ens19 on sa-isp's WAN segment before ens18's route came back, so the first default was via ens19 although the
    management default via ens18 was there too."""
    routes = default_routes()
    for gw, dev in routes:
        if prefer and dev == prefer:
            return gw, dev
    return routes[0] if routes else (None, None)


def reach_forgejo():
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    rc, out = sh(f"curl -sS -m 8 -o /dev/null -w '%{{http_code}}' https://{host}/")
    return rc == 0 and out[:1] in "23", out


def nic_mac(name, ns=None):
    rc, out = sh(f"cat /sys/class/net/{name}/address", ns=ns)
    return out.strip()


def systemd_run(unit, cmd, ns=None, restart=False, props=()):
    """Start a long-running command as a transient unit that survives this CI job."""
    sh(f"systemctl stop {unit}.service 2>/dev/null; systemctl reset-failed {unit}.service 2>/dev/null")
    argv = ["systemd-run", f"--unit={unit}", "--collect"]
    if restart:
        argv += ["--property=Restart=always", "--property=RestartSec=2"]
    argv += [f"--property={p}" for p in props]
    argv += (["ip", "netns", "exec", ns] if ns else []) + shlex.split(cmd)
    rc, out = sh(argv)
    time.sleep(1)
    active = sh(f"systemctl is-active {unit}.service")[1]
    return rc == 0 and active == "active", out


BROKER_CERT = f"{STATE}/broker.crt"
BROKER_KEY = f"{STATE}/broker.key"
BROKER_ANCHOR = "/etc/ca-certificates/trust-source/anchors/dmz-rig-broker.crt"


def broker_cert(ip):
    """cliw: a throw-away self-signed certificate for the broker stub (the box refuses an http update URL) -> its PEM, or None."""
    os.makedirs(STATE, exist_ok=True)
    rc, out = sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3",
                  "-keyout", BROKER_KEY, "-out", BROKER_CERT, "-subj", "/CN=dmz-rig-broker",
                  "-addext", f"subjectAltName=IP:{ip}", "-addext", "basicConstraints=critical,CA:TRUE",
                  "-addext", "keyUsage=critical,digitalSignature,keyCertSign", "-addext", "extendedKeyUsage=serverAuth"])
    if rc:
        print(f"broker_cert: {out[-200:]}", flush=True)
        return None
    os.chmod(BROKER_KEY, 0o600)
    with open(BROKER_CERT) as fh:
        return fh.read()


def trust_broker_cert(pem):
    """The DUT: add the stub's certificate to the system trust store, so `dmzctl`, dmz-he-update.service and keepalived's ipv6.sh all
    accept it (an environment variable would reach only one of them). Additive: the real broker's certificate still verifies."""
    if not pem:
        return False
    os.makedirs(os.path.dirname(BROKER_ANCHOR), exist_ok=True)
    with open(BROKER_ANCHOR, "w") as fh:
        fh.write(pem)
    rc, out = sh("update-ca-trust 2>&1 || trust extract-compat 2>&1")
    return rc == 0


def stop_unit(unit):
    sh(f"systemctl stop {unit}.service 2>/dev/null; systemctl reset-failed {unit}.service 2>/dev/null")


HOME_DIR = f"{STATE}/home"


def impl():
    """DMZ_IMPL: `dmzd` (the Go build of this repository, default); `formula` (the Ansible role) is not in this tree any more."""
    v = os.environ.get("DMZ_IMPL", "") or "dmzd"
    if v not in ("formula", "dmzd"):
        raise ValueError(f"DMZ_IMPL={v!r}: formula or dmzd")
    return v


def dmzd_bin_dir():
    return os.environ.get("DMZD_BIN_DIR") or f"{STATE}/dmzd/bin"


def dmzctl_argv(home=None):
    """argv prefix that runs dmzctl: the Python script under the interpreter (formula), the static binary (dmzd).
    home is the tree holding bin/ (default: the staged home); for dmzd the binary comes from the staged bin/ whatever the tree."""
    home = home or HOME_DIR
    if impl() == "dmzd":
        return [os.path.join(home, "bin", "dmzctl")]
    return [sys.executable, os.path.join(home, "bin", "dmzctl")]


def dmzctl_argv_unstaged(root):
    """dmzctl before anything is staged (validating configs on a checkout): the checkout's script, or the fetched dmzd binary."""
    if impl() == "dmzd":
        return [os.path.join(dmzd_bin_dir(), "dmzctl")]
    return [sys.executable, os.path.join(root, "bin", "dmzctl")]


def client_argv():
    """argv prefix that runs dmz-client from the staged home (python script, or the Go binary)."""
    path = os.path.join(HOME_DIR, "bin", "dmz-client")
    return [path] if impl() == "dmzd" else ["python3", path]


def stage_home_dmzd():
    shutil.rmtree(HOME_DIR, ignore_errors=True)
    os.makedirs(HOME_DIR)
    src = dmzd_bin_dir()
    if not os.path.isdir(src):
        raise RuntimeError(f"no dmzd binaries in {src} (dmzd_build.py fetch puts them there)")
    shutil.copytree(src, os.path.join(HOME_DIR, "bin"))
    for f in os.listdir(os.path.join(HOME_DIR, "bin")):
        os.chmod(os.path.join(HOME_DIR, "bin", f), 0o755)
    shutil.copytree(os.path.join(ROOT, "examples"), os.path.join(HOME_DIR, "examples"), ignore=shutil.ignore_patterns("__pycache__"))
    return HOME_DIR


def stage_home():
    """A copy of the code under test that outlives the job's checkout, with the rig's playbook switches.

    dmzctl and ansible-playbook run from here (DMZ_HOME), so every apply, including the ones the
    `dmzctl fw|addr|vpn|dhcp ...` editing commands start themselves, leaves /etc/resolv.conf alone.
    With DMZ_IMPL=dmzd: bin/ holds the dmzd binaries (DMZD_BIN_DIR), no role and no playbook (see stage_home_dmzd).
    """
    if impl() == "dmzd":
        return stage_home_dmzd()
    shutil.rmtree(HOME_DIR, ignore_errors=True)
    os.makedirs(HOME_DIR)
    for item in ("ansible.cfg", "inventory.ini", "site.yml", "roles", "dmz", "bin", "examples"):
        src = os.path.join(ROOT, item)
        dst = os.path.join(HOME_DIR, item)
        if os.path.isdir(src):
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
        elif os.path.exists(src):
            shutil.copy(src, dst)
    os.makedirs(f"{HOME_DIR}/group_vars", exist_ok=True)
    with open(f"{HOME_DIR}/group_vars/all.yml", "w") as fh:
        fh.write("dmz_manage_resolv_conf: false\n")
    return HOME_DIR


def suite_opt(name, default):
    """`name: value` line of tests/rig/SUITE (e.g. `soak: 600`), as an int when the default is one."""
    try:
        with open(os.path.join(HERE, "SUITE")) as fh:
            for ln in fh:
                if ln.lower().startswith(name + ":"):
                    v = ln.split(":", 1)[1].strip()
                    return int(v) if isinstance(default, int) else v
    except (OSError, ValueError):
        pass
    return default


C6_MARK = "this is not nft"


NFT_PATH = "/usr/bin/nft"
C6_NFT_WRAPPER = """#!/bin/sh
# C6 (dmzd): `nft -c` fails like a corrupted ruleset would; every other call goes to the real nft.
for a in "$@"; do
    case "$a" in
        -c|--check) echo "Error: syntax error, unexpected identifier ({mark})" >&2; exit 1;;
    esac
done
exec {real} "$@"
"""


def stage_broken_copy_dmzd(dst, real_nft=None):
    """C6 for dmzd: a directory holding a wrapper `nft` (first on PATH for that apply, and bind-mounted over /usr/bin/nft in a private
    mount namespace, because the rendered validate commands call /usr/bin/nft by absolute path)."""
    real = real_nft or shutil.which("nft") or "/usr/bin/nft"
    shutil.rmtree(dst, ignore_errors=True)
    os.makedirs(dst)
    path = os.path.join(dst, "nft")
    kept = os.path.join(dst, "nft.real")           # a copy: the wrapper is bind-mounted over the original during the apply
    shutil.copy2(os.path.realpath(real), kept)
    with open(path, "w") as fh:
        fh.write(C6_NFT_WRAPPER.format(mark=C6_MARK, real=shlex.quote(kept)))
    os.chmod(path, 0o755)
    return dst


def stage_broken_copy(dst=None):
    """C6: a copy of the staged code whose firewall renderer corrupts the ruleset it hands to `nft -c`
    (dmzd: a directory with a wrapper nft that refuses `-c`)."""
    dst = dst or HOME_DIR + "-c6"
    if impl() == "dmzd":
        return stage_broken_copy_dmzd(dst)
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(HOME_DIR, dst, symlinks=True)
    path = f"{dst}/dmz/render/firewall.py"
    with open(path) as fh:
        src = fh.read()
    old = "plan.add_file(paths.NFT_FILE, build(m),"
    if old not in src:
        raise RuntimeError("firewall.py changed: update stage_broken_copy")
    new = ('plan.add_file(paths.NFT_FILE, build(m).replace("table inet dmz {", "table inet dmz {\\n    '
           + C6_MARK + ';", 1),')
    with open(path, "w") as fh:
        fh.write(src.replace(old, new))
    return dst


def rig_env():
    env = dict(os.environ, DMZ_HOME=HOME_DIR)
    if impl() == "dmzd":
        env["DMZ_APPLY_VARS"] = "dmz_manage_resolv_conf=false"       # what group_vars/all.yml carries for the formula
    return env


def stage_scripts():
    """Copy the rig scripts to a stable path that outlives the job's checkout."""
    dst = f"{STATE}/bin"
    os.makedirs(dst, exist_ok=True)
    for f in os.listdir(HERE):
        if f.endswith(".py") or f.endswith(".json"):
            shutil.copy(os.path.join(HERE, f), dst)
    return dst


# ====================================================================== DUT
# split-ha's fixed link-local addresses (phase SP) stay on a NIC when its configuration goes; a VIP pair's tunnel then sends from them and every apply sets the peer's
# endpoint back (run 1808). Removed before a run and by the rollback.
SPLIT_LL_SH = 'for n in ens19 ens20; do for a in fe80::1 fe80::2; do ip -6 addr del "$a/64" dev "$n" 2>/dev/null; done; done; :'
ROLLBACK_SH = """#!/bin/sh
# Written by tests/rig/suitelib.py. Puts the node back as it was before the rig configured it.
exec >>{state}/rollback.log 2>&1
echo "== rollback $(date -u +%FT%TZ)"
nft delete table inet dmz 2>/dev/null
nft delete table inet dmz_ns 2>/dev/null
nft delete table inet rigdead 2>/dev/null; nft delete table inet rigcut 2>/dev/null       # phase W: a node made "dead", the HA link cut
for u in $(systemctl list-units --all --plain --no-legend 'dmz-*' | awk '{{print $1}}') {units}; do
    systemctl stop "$u" 2>/dev/null; systemctl disable "$u" 2>/dev/null
done
pkill -x tcpdump 2>/dev/null; pkill -x dhcpcd 2>/dev/null; ip link del wan0 2>/dev/null; ip neigh flush dev ens18 2>/dev/null; ip link del swm0 2>/dev/null; rm -f /var/lib/dmz/ha-takeback.json /run/dmz/ha.* /run/dmz/ha-guard.sock     # phase W: the shared WAN
for n in $(ip netns list 2>/dev/null | awk '{{print $1}}'); do ip netns del "$n" 2>/dev/null; done
for i in $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{{print $2}}' | cut -d@ -f1); do ip link del "$i" 2>/dev/null; done
for i in $(ip -o link show type vlan 2>/dev/null | awk -F': ' '{{print $2}}' | cut -d@ -f1); do ip link del "$i" 2>/dev/null; done
for i in $(ip -o link show type bond 2>/dev/null | awk -F': ' '{{print $2}}' | cut -d@ -f1) $(ip -o link show type bridge 2>/dev/null | awk -F': ' '{{print $2}}' | cut -d@ -f1); do ip link del "$i" 2>/dev/null; done
for i in $(ip -o link show type sit 2>/dev/null | awk -F': ' '{{print $2}}' | cut -d@ -f1 | grep '^he-'); do ip link del "$i" 2>/dev/null; done
rm -f /etc/systemd/system/dmz-*.service /etc/systemd/system/dmz-*.timer /etc/sysctl.d/*dmz*.conf
# the time service (R-TIME-3): dmzd's chronyd (with the shared-WAN role drop-in and the role script) goes; the package stays; the host's own sync comes back
systemctl stop chronyd.service 2>/dev/null; systemctl disable chronyd.service 2>/dev/null
rm -rf /etc/systemd/system/chronyd.service.d/dmz-time.conf /usr/lib/dmz/time /run/dmz/chrony-sources.d
systemctl is-enabled --quiet systemd-timesyncd.service 2>/dev/null && systemctl start systemd-timesyncd.service 2>/dev/null
rm -rf /etc/dmz
[ -L /etc/bird.conf ] && rm -f /etc/bird.conf
rm -f /etc/bird/dmz-*.conf
if [ -d {backup}/network ]; then
    rm -rf /etc/systemd/network && cp -a {backup}/network /etc/systemd/network
fi
if [ -f {backup}/resolv.conf ]; then cp -a --remove-destination {backup}/resolv.conf /etc/resolv.conf; fi
if [ -f {backup}/hosts ]; then cp -a --remove-destination {backup}/hosts /etc/hosts; fi
if [ -s {backup}/hostname ]; then cp -a --remove-destination {backup}/hostname /etc/hostname; hostnamectl set-hostname "$(cat /etc/hostname)" 2>/dev/null; fi     # report-143: dmzd writes both (R-CFG-64)
systemctl daemon-reload
networkctl reload
for n in ens19 ens20 ens21; do ip addr flush dev "$n" scope global 2>/dev/null; done
""" + SPLIT_LL_SH + """
ip -6 addr flush dev ens18 scope global 2>/dev/null; ip -6 route flush default dev ens18 2>/dev/null     # an IPv6 test config (phase V)
for n in ens18 ens19 ens20 ens21; do ip link set "$n" up 2>/dev/null; networkctl reconfigure "$n" 2>/dev/null; done
# phase W: neighbours (the client-net gateway, cliw) that learned the shared MAC for this node's address learn its real MAC again
sleep 2; ip neigh flush dev ens18 2>/dev/null; arping -U -c 2 -I ens18 {rigip} >/dev/null 2>&1
# phase SP: the side path goes last, when ens18 has its own address again; dmzd's publishing account goes too
systemctl stop rig-mgmt.service 2>/dev/null
# the runner's open connection is bound to the side path's address: end it, or its last report waits for the TCP timeout and the job is lost (run 1799)
for a in $(ip -4 -o addr show dev rigmg0 2>/dev/null | awk '{{print $4}}' | cut -d/ -f1); do ip link del rigmg0; ss -K -tn state established src "$a" >/dev/null 2>&1; done
ip link del rigmg0 2>/dev/null; ip route flush table 166 2>/dev/null
while ip rule del pref 90 2>/dev/null; do :; done; while ip rule del pref 91 2>/dev/null; do :; done
rm -f /etc/haproxy/dmzd.cfg /etc/systemd/system/dmz-publish.socket /etc/sysusers.d/dmz-publish.conf; systemctl daemon-reload
echo "== rollback done"
"""
UNITS = ["kea-dhcp4", "dnsdist", "knot-resolver", "kresd@1", "keepalived", "conntrackd", "bird", "nftables"]


NETDIAG = f"{STATE}/netdiag.txt"


def runner_sockets(tid, kill=False):
    """Run 54: after an apply the runner's log upload stalled for 15 minutes (hosta, hostc, hostb) while new connections to the
    CI server worked, so the runner's long-lived connection is probably dead after the apply. Write what the node sees to a file
    (the job log is the thing that stalls; the clean job prints the file) and, with kill, destroy the runner's sockets to the
    server so it reconnects at once (ss -K needs INET_DIAG_DESTROY)."""
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    ips = sorted({ln.split()[0] for ln in sh(f"getent ahostsv4 {host}")[1].splitlines() if ln.strip()})
    out = [f"== {tid} {time.strftime('%H:%M:%S')} {host} -> {ips}"]
    for ip in ips:
        out.append(sh(f"ss -tnoi state established dst {ip}")[1])
        out.append(sh(f"conntrack -L -d {ip} 2>&1 | head -10")[1])
        if kill:
            out.append("ss -K: " + sh(f"ss -K -tn state established dst {ip} 2>&1 | head -10")[1])
    out.append(sh("sysctl net.netfilter.nf_conntrack_tcp_loose net.ipv4.tcp_retries2 2>&1")[1])
    out.append(sh("nft list ruleset 2>&1 | grep -nE 'invalid|counter.*drop' | head -10")[1])
    with open(NETDIAG, "a") as fh:
        fh.write("\n".join(out) + "\n")


def diagnose(why):
    host = os.environ.get("RIG_CI_HOST", "git.ashbyte.com")
    print(f"::group::DIAGNOSTICS ({why})", flush=True)
    for title, cmd in (
        ("ip addr", "ip -br addr; ip -4 route | head -n 15; ip -4 rule"),
        # report-14 (runs 349, 390, 396): an apply whose Kea restart fails after 60 s or more. What was in force at that moment: the drop-in, the overlay, the pin, the unit
        ("kea overlay", "ls -la /etc/systemd/system/kea-dhcp4.service.d/ 2>&1; head -n 20 /etc/systemd/system/kea-dhcp4.service.d/*.conf 2>&1; "
                        "ip -6 -br addr show dev wgha0 2>&1; wg show wgha0 2>&1 | head -n 8; ls -la /var/lib/dmz /etc/dmz/ha 2>&1 | head -n 30; "
                        "systemctl is-active dmz-ha-overlay-endpoint dmz-ha-guard; systemctl status kea-dhcp4 --no-pager -l 2>&1 | tail -n 14; "
                        "journalctl -u kea-dhcp4 -u dmz-ha-overlay-endpoint --no-pager -n 25 2>&1 | cut -c1-220"),
        ("nft ruleset", "nft list ruleset | head -300"),
        ("resolvectl", "resolvectl status | head -40; cat /etc/resolv.conf"),
        ("dns", f"getent ahostsv4 {host}"),
        ("ping gateway", f"ping -c2 -W2 {GATEWAY}"),
        ("routes to DNS and CI", "for d in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf) $(getent ahostsv4 %s | awk '{print $1}' | sort -u); "
                                 "do ip route get $d; done" % host),
        ("neighbours on ens18", "ip neigh show dev ens18; ip -br addr"),
        ("arp sysctls", "sysctl net.ipv4.conf.all.arp_ignore net.ipv4.conf.ens18.arp_ignore net.ipv4.conf.wan0.arp_ignore "
                        "net.ipv4.conf.all.arp_announce net.ipv4.conf.ens18.arp_announce net.ipv4.conf.wan0.arp_announce 2>&1"),
        ("curl", f"curl -sSv -m 8 -o /dev/null https://{host}/ 2>&1 | head -20"),
        ("services", "systemctl --no-pager --failed; systemctl is-active nftables kea-dhcp4 dnsdist knot-resolver "
                     "keepalived conntrackd systemd-networkd systemd-resolved"),
        ("resolved", "for f in /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/*.conf /run/systemd/resolved.conf.d/*.conf; do "
                     "[ -f $f ] && { echo \"== $f\"; grep -v '^#' $f; }; done; "
                     "systemctl show systemd-resolved -p ActiveEnterTimestamp -p MainPID; ss -H -lunp 'sport = :53'"),
        ("journal", "journalctl -b --no-pager -n 60 -u systemd-networkd -u systemd-resolved -u nftables "
                    "-u keepalived -u 'dmz-*'"),
    ):
        print(f"--- {title}", flush=True)
        print(sh(cmd, timeout=60)[1][-3000:], flush=True)
    print("::endgroup::", flush=True)


def rearm_deadman():
    """Push the dead-man timer out again (called at the start of every block on a firewall)."""
    if not os.path.exists(ROLLBACK):
        return
    sh(f"systemctl stop {TIMER}.timer {TIMER}.service 2>/dev/null; systemctl reset-failed {TIMER}.service 2>/dev/null")
    sh(["systemd-run", f"--unit={TIMER}", f"--on-active={DEADMAN_MIN}m", ROLLBACK])


def print_changes(out, label="second apply"):
    """What an apply that should have changed nothing did: Ansible's `changed:` lines with their task, or dmzd's own action lines (C2, run 966)."""
    task = ""
    for ln in out.splitlines():
        if ln.startswith("TASK"):
            task = ln
        elif ln.startswith("changed:"):
            print(f"CHANGED in {task}: {ln}", flush=True)
        elif re.match(r"(installed|removed|created|handler|enabled|disabled|started|stopped|ERROR|unused NICs)\b", ln):
            print(f"CHANGED ({label}): {ln}", flush=True)


SPLIT_FILES = ("/etc/dmz/node.yml", "/etc/dmz/dmzd.yml")  # R-CFG-58: the two-file layout


def zone_key(entry):
    """The zone name of a lan entry, as config.zoneKeyOf: name, else link, else lan0."""
    return entry.get("name") or entry.get("link") or "lan0"


def fold_zones(doc):
    """R-CFG-62 (Q-CFG-12): dmzd.yml's zones.<zone>.dhcp goes back into the lan entry of that zone, so the merged pair is one whole document again (run
    1282: a shallow merge kept `zones:` and lost every lan dhcp, and each mutated document failed validate). dmzd.yml's dhcp wins, as in config.foldZones."""
    zones = doc.pop("zones", None) or {}
    lan = doc.get("lan")
    entries = [lan] if isinstance(lan, dict) else [e for e in (lan or []) if isinstance(e, dict)]
    for name, z in zones.items():
        for e in entries:
            if zone_key(e) == name and isinstance(z, dict) and "dhcp" in z:
                e["dhcp"] = z["dhcp"]
                break
        else:
            raise ValueError(f"dmzd.yml: zones.{name}: no lan zone named {name} in node.yml")
    return doc


class DUT:
    """A firewall node under test: save state, arm the dead-man timer, apply, mutate, roll back."""

    def __init__(self, node, tests):
        self.node, self.t = node, tests
        self.legacy_path = "/etc/dmz/gateway.yml"
        self.applied = False
        self.time_settled = False       # the first doctor after an apply waits (bounded) for chronyd to synchronise, see dmzctl()

    @property
    def cfg_path(self):
        """The configuration path dmzd is given (`dmzd serve --config`): dmzd.yml once the box has split (R-CFG-58; it reads node.yml beside it), else gateway.yml."""
        return SPLIT_FILES[1] if os.path.exists(SPLIT_FILES[0]) else self.legacy_path

    def put_doc(self, src):
        """Install src, a whole document, as the node's configuration: the pair goes (R-CFG-61: the next apply splits the one file again)."""
        for f in SPLIT_FILES:
            with contextlib.suppress(FileNotFoundError):
                os.remove(f)
        shutil.copy(src, self.legacy_path)

    # -- safety
    def install_netheal(self):
        """rig-netheal (netheal.py): the timer that relearns this node's MAC on the client net and keeps the runner polling; idempotent."""
        sys.path.insert(0, HERE)
        import netheal
        try:
            if netheal.install(ip_of(self.node), sh):
                print(f"rig-netheal installed on {self.node}", flush=True)
        except OSError as ex:
            print(f"rig-netheal: not installed: {ex}", flush=True)

    def repair_base(self):
        """Run 179 (phase E, the baseline check after the rollback): hostb's saved network directory already held 10-dmz-wan/lan/ha.network, so
        every rollback restored a dmzd-rendered base (the rig's 10-rig-*.network files, which carry hostb's .12 and the HA link address, were
        gone) and nothing noticed. A node that is not configured by dmzd (no /etc/dmz/gateway.yml) and still has dmzd's networkd files was
        left that way by an aborted run: remove them and write the rig's own files again (netconf.py, with its guard) BEFORE the snapshot is taken."""
        prof = os.environ.get("DMZ_RIG_PROFILE", "main")
        left = glob.glob("/etc/systemd/network/*-dmz-*")
        if not left or os.path.exists(self.cfg_path):
            return
        if prof == "sa":
            self.drop_dmz_netfiles(left)
            return
        if prof not in ("", "main"):
            return      # run 184 (xrig): the repair rewrote the runner NIC mid-run and the CI check timed out on hosta and hostb; main profile only
        try:
            with open(os.path.join(HERE, "network.json")) as fh:
                if self.node not in json.load(fh)["nodes"]:       # rig-sa has its own plan: not repaired here
                    return
        except (OSError, ValueError, KeyError):
            return
        for f in left:
            os.remove(f)
        rc, out = sh([sys.executable, f"{HERE}/netconf.py", self.node, "--in-job"], timeout=300)
        self.t.rec("dut.base-repaired", "PASS" if rc == 0 else "FAIL",
                   f"removed {len(left)} leftover dmzd networkd file(s) and rewrote the rig's base: {out[-160:]}")

    def drop_dmz_netfiles(self, left):
        """rig-sa (run 912): phase G reboots sa-a without a cleanup, and the next run's prepare saved the mesh's networkd files (the he-wan0 tunnel,
        20-dmz-vh-remote) as the base, so every rollback put them back and every apply had to delete them (55 s, the peer took the WAN first). rig-sa
        has no netconf plan to rewrite, so only dmzd's own files go, never one that matches the runner's NIC, then networkd reloads."""
        gone = []
        for f in sorted(left):
            try:
                with open(f) as fh:
                    if re.search(r"(?m)^\s*Name\s*=.*\bens18\b", fh.read()):
                        continue
            except OSError:
                continue
            os.remove(f)
            gone.append(os.path.basename(f))
        if gone:
            rc, out = sh("networkctl reload")
            self.t.rec("dut.base-repaired", "PASS" if rc == 0 else "FAIL",
                       f"removed {len(gone)} leftover dmzd networkd file(s) from the base (none on ens18): {', '.join(gone)}; networkctl reload rc={rc}")

    def prepare(self, minutes=None):
        minutes = minutes or DEADMAN_MIN
        os.makedirs(BACKUP, exist_ok=True)
        self.install_netheal()
        ok, out = reach_forgejo()
        if not self.t.rec("dut.preflight", "PASS" if ok else "ERROR", f"CI server reachable (http {out})"):
            return False
        self.repair_base()
        sh(SPLIT_LL_SH)
        # The previous phase's leases (a K storm leaves thousands in the memfile) are warned about on every load of a configuration with other subnets:
        # run 426 (B C D V after K) had 16039 Kea log lines suppressed by journald in a minute, the control socket timed out and the VLAN clients got no reply.
        # A fresh lease file for every phase, with Kea stopped.
        sh("systemctl stop kea-dhcp4.service 2>/dev/null; rm -f /var/lib/kea/kea-leases4.csv /var/lib/kea/kea-leases4.csv.1 /var/lib/kea/kea-leases4.csv.2 /var/lib/kea/kea-leases4.csv.completed; true")
        # a node rebooted by phase G comes back at the hypervisor's 9100 on the NICs dmzd's own .link files name (run 301: doctor mtu.link defect on hosta and sa-a): 1500 max (owner, 2026-11-13)
        sh("for n in /sys/class/net/en*; do n=${n##*/}; m=$(cat /sys/class/net/$n/mtu); [ \"$m\" -gt 1500 ] && ip link set dev $n mtu 1500; done; true")
        shutil.rmtree(f"{BACKUP}/network", ignore_errors=True)
        shutil.copytree("/etc/systemd/network", f"{BACKUP}/network", symlinks=True)
        sh(f"cp -a --remove-destination -L /etc/resolv.conf {BACKUP}/resolv.conf")
        for f in ("hosts", "hostname"):          # report-143: the node's own name and its CI server entry (docs/ci/RIG-NETWORK.md)
            sh(f"rm -f {BACKUP}/{f}; cp -a -L /etc/{f} {BACKUP}/{f}")
        with open(ROLLBACK, "w") as fh:
            fh.write(ROLLBACK_SH.format(state=STATE, backup=BACKUP, units=" ".join(UNITS), rigip=ip_of(self.node)))
        os.chmod(ROLLBACK, 0o755)
        # runs 1117-1133: hostb lost the system bus ("Failed to connect to system scope bus") after the perf phase and kept it for every later phase, so
        # nothing could arm the timer. systemd's private socket still works as root: re-exec systemd and bring the bus back, then go on.
        if "Failed to connect" in sh("systemctl is-system-running 2>&1")[1]:
            print("::warning::system bus unreachable on this node; trying systemctl daemon-reexec and restarting dbus", flush=True)
            sh("systemctl daemon-reexec 2>&1; sleep 2; systemctl restart dbus.socket dbus.service dbus-broker.service 2>&1; sleep 3; true")
            print(sh("systemctl is-system-running 2>&1")[1], flush=True)
        sh(f"systemctl stop {TIMER}.timer {TIMER}.service 2>/dev/null; systemctl reset-failed {TIMER}.service 2>/dev/null")
        rc, out = sh(["systemd-run", f"--unit={TIMER}", f"--on-active={minutes}m", ROLLBACK])
        armed = sh(f"systemctl is-active {TIMER}.timer")[1] == "active"
        return self.t.rec("dut.deadman", "PASS" if rc == 0 and armed else "FAIL",
                          f"dead-man timer armed for {minutes} min" + ("" if rc == 0 and armed else f": systemd-run rc={rc} {str(out)[-200:]!r}, timer {sh(f'systemctl is-active {TIMER}.timer')[1]!r}"))

    def rollback(self):
        rc, out = sh([ROLLBACK], timeout=180)
        if os.path.exists(NETDIAG):
            print("::group::netdiag (socket state around the applies)\n" + open(NETDIAG).read() + "::endgroup::", flush=True)
            os.remove(NETDIAG)
        time.sleep(5)
        self.install_netheal()                    # the rollback leaves it alone (it is not a dmz-* unit); this only makes sure
        ok, o = reach_forgejo()
        gw, dev = default_route(prefer="ens18")
        others = [f"{g} {d}" for g, d in default_routes() if d != "ens18"]
        good = rc == 0 and ok and gw and dev == "ens18" and "table inet dmz" not in sh("nft list tables")[1]
        self.t.rec("dut.rollback", "PASS" if good else "FAIL",
                   f"rc={rc} CI reachable={ok} default via {gw} {dev}" + (f" (also via {', '.join(others)})" if others else ""))
        if good:
            sh(f"systemctl stop {TIMER}.timer")
            self.t.rec("dut.deadman-stop", "PASS", "rollback verified, dead-man timer stopped")
        else:
            self.t.rec("dut.deadman-stop", "FAIL", "rollback NOT verified: dead-man timer left armed")
        return good

    # -- config
    def write(self, cfg):
        import yaml
        os.makedirs("/etc/dmz", exist_ok=True)
        tmp = f"{STATE}/gateway-{self.node}.yml"
        with open(tmp, "w") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
        return tmp

    def validate(self, path):
        return sh(dmzctl_argv() + ["-c", path, "validate"], env=rig_env())

    @staticmethod
    def dmzd_apply_argv(tags=None, extra=None):
        """The `dmzctl apply` argv with the meaning of the ansible-playbook call: --tags, -e pairs and --check pass, --diff and
        `-e dmz_install_tools=false` (dmzd has no tools step) are dropped."""
        argv = dmzctl_argv() + ["apply"]
        if tags:
            argv += ["--tags", tags]
        extra = list(extra or [])
        i = 0
        while i < len(extra):
            a = extra[i]
            if a == "--diff":
                i += 1
            elif a == "-e" and i + 1 < len(extra):
                if extra[i + 1] != "dmz_install_tools=false":
                    argv += ["-e", extra[i + 1]]
                i += 2
            elif a.startswith("-e") and len(a) > 2:
                if a[2:] != "dmz_install_tools=false":
                    argv += ["-e", a[2:]]
                i += 1
            else:
                argv.append(a)                  # --check and anything else
                i += 1
        return argv

    def ansible(self, tags=None, extra=None, timeout=1500, home=None):
        if impl() == "dmzd":
            env = rig_env()
            if home and home != HOME_DIR:                   # C6: the directory with the wrapper nft goes first on PATH
                env["PATH"] = home + os.pathsep + env.get("PATH", os.defpath)
            argv = self.dmzd_apply_argv(tags, extra)
            if home and home != HOME_DIR:
                argv = ["unshare", "-m", "--propagation", "private", "sh", "-c",
                        'mount --bind "$1" "$2" && shift 2 && exec "$@"', "sh", os.path.join(home, "nft"), NFT_PATH] + argv
            t0 = time.time()
            try:
                cp = subprocess.run(argv, cwd=HOME_DIR, env=env, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return 124, f"timeout after {timeout}s", time.time() - t0
            return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip(), time.time() - t0
        home = home or HOME_DIR
        cmd = ["ansible-playbook", "-i", "inventory.ini", "site.yml"]
        if tags:
            cmd += ["--tags", tags]
        cmd += extra or []
        t0 = time.time()
        cp = subprocess.run(cmd, cwd=home, env=dict(rig_env(), DMZ_HOME=home), capture_output=True, text=True, timeout=timeout)
        return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip(), time.time() - t0

    def apply(self, cfg, tid="apply", tags=None):
        """Write cfg (a dict) to /etc/dmz/gateway.yml and run the role; returns (rc, out)."""
        self.time_settled = False
        import rigcfg  # noqa: E402 (rigcfg imports this module)
        cfg = rigcfg.with_ship(cfg, self.node)  # R-LOG-15: the nodes that ship through dmzd's own Vector
        tmp = self.write(cfg)
        rc, out = self.validate(tmp)
        if rc:
            self.t.rec(f"{tid}.validate", "FAIL", out[-300:])
            return rc, out
        for nic in ("ens19", "ens20", "ens21"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(f"/etc/systemd/network/10-rig-{nic}.network")
        # R-CFG-58: a box that has split reads the pair, never gateway.yml; the harness's document is the whole one (put_doc)
        self.put_doc(tmp)
        runner_sockets(f"{tid}.before")
        rc, out, dt = self.ansible(tags=tags)
        runner_sockets(f"{tid}.after", kill=True)
        self.applied = True
        m = re.search(r"changed=(\d+)", out)
        self.last_changed = int(m.group(1)) if m else None
        print(out[-2500:], flush=True)
        time.sleep(4)
        ok, o = reach_forgejo()
        self.t.rec(f"{tid}.health", "PASS" if rc == 0 and ok else "FAIL",
                   f"role rc={rc} in {dt:.0f}s, changed={self.last_changed}, CI reachable={ok} ({o[-60:]})")
        if not ok or rc:
            diagnose(f"{tid}: rc={rc} CI reachable={ok}")
        return rc, out

    def load(self):
        """The document in force: the merged pair when the box has split (R-CFG-59; the two files own disjoint top-level keys), else gateway.yml."""
        import yaml
        if os.path.exists(SPLIT_FILES[0]):
            doc = {}
            for f in SPLIT_FILES:
                with open(f) as fh:
                    doc.update(yaml.safe_load(fh) or {})
            return fold_zones(doc)
        with open(self.legacy_path) as fh:
            return yaml.safe_load(fh)

    def mutate(self, tid, fn, tags=None):
        """Apply fn(cfg) to the running config. Returns the previous config for restore()."""
        old = self.load()
        import copy
        new = copy.deepcopy(old)
        fn(new)
        rc, _ = self.apply(new, tid=tid, tags=tags)
        return old if rc == 0 else None

    def dmzctl(self, args, timeout=600):
        """Run dmzctl from the staged home (an editing command applies itself, with the rig's switches)."""
        argv = dmzctl_argv() + (shlex.split(args) if isinstance(args, str) else list(args))
        if "doctor" in argv[len(dmzctl_argv()):][:1] and not self.time_settled:
            self.wait_time_sync()
        try:
            cp = subprocess.run(argv, cwd=HOME_DIR, env=rig_env(), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, f"timeout after {timeout}s"
        return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()

    def doctor_settled(self, within=30):
        """`dmzctl ha rate-reset`, then `dmzctl doctor --json` once the guard's status file no longer carries AL-HA-30. The doctor reads that file, which the guard
        rewrites on its next tick, so a doctor run straight after the reset still sees the old alarm (runs 386 and 388: ha.rolerate on a reset node). -> (rc, out)."""
        reset_rc, _ = self.dmzctl(["ha", "rate-reset"])
        end = time.time() + within
        while True:
            rc, out = self.dmzctl(["doctor", "--json"])
            if "ha.rolerate" not in out or time.time() >= end:
                if reset_rc != 0 and "ha.rolerate" in out:    # a VIP pair refuses rate-reset (Q-HA-29): its own apply's keepalived restart tripped the limiter (runs 497, 510)
                    out = without_limiter(out)
                return rc, out
            time.sleep(3)

    def wait_time_sync(self, timeout=45):
        """R-TIME-13: doctor raises AL-TIME-1 (a defect, a non-zero exit) while chronyd is not synchronised, which is true for the first seconds after an apply
        installs and starts it (the sources are the coordinators, rigcfg.time_servers). The first doctor after an apply therefore waits, bounded, for chronyd to
        sync; it is a no-op when chronyd does not run (a node that is not configured, or one a block stopped on purpose) and once per apply."""
        self.time_settled = True
        ok, secs, tr = rigtime.wait_sync(sh, timeout)
        if secs:
            print(f"time: chronyd on {self.node} {'synchronised' if ok else 'NOT synchronised'} after {secs:.0f}s, before doctor ({tr})", flush=True)
        return ok

    def edit(self, args, tid):
        """A dmzctl editing command that applies itself; then check the node still reaches CI."""
        t0 = time.time()
        rc, out = self.dmzctl(args)
        time.sleep(3)
        ok, _ = reach_forgejo()
        label = args if isinstance(args, str) else " ".join(args)
        self.t.rec(f"{tid}.apply", "PASS" if rc == 0 and ok else "FAIL",
                   f"dmzctl {label}: rc={rc} in {time.time() - t0:.0f}s CI reachable={ok} {'' if rc == 0 else out[-300:]}")
        if rc == 0:
            self.applied = True
        return rc == 0


def nft_counter_packets(ruleset, comment):
    """Packets of the first rule whose comment contains `comment` in `nft list table inet dmz`."""
    for ln in ruleset.splitlines():
        if comment in ln:
            m = re.search(r"counter packets (\d+)", ln)
            if m:
                return int(m.group(1))
    return None


# ==================================================================== client
class Client:
    """cli1/cli2: the isonet NIC lives in netns `lan`; ens18 stays on the management path."""

    def __init__(self, node, tests, nic="ens19"):
        self.node, self.t, self.nic = node, tests, nic
        self.lease = None

    def setup_ns(self):
        os.makedirs(STATE, exist_ok=True)
        self.teardown_ns(quiet=True)
        sh(f"ip netns add {NETNS}")
        mac = nic_mac(self.nic)
        with open(f"{STATE}/lan-nic-mac", "w") as fh:
            fh.write(mac)
        # networkd must let go of the NIC before it moves, or it fights over the new namespace
        sh(f"networkctl down {self.nic} 2>/dev/null; ip addr flush dev {self.nic}")
        rc, out = sh(f"ip link set {self.nic} netns {NETNS}")
        if rc:
            return False, out
        sh(f"ip link set lo up; ip link set {self.nic} up", ns=NETNS)
        sh(f"ip link set lo up", ns=NETNS)
        return True, f"{self.nic} ({mac}) is in netns {NETNS}"

    def configure(self, lease, default=True):
        """Put a lease's address (and default route and DNS) on the NIC in the namespace."""
        sh(f"ip addr add {lease.ip}/{lease.prefix} dev {self.nic}", ns=NETNS)
        if default and lease.router:
            sh("ip route del default 2>/dev/null; ip route add default via %s dev %s" % (lease.router[0], self.nic),
               ns=NETNS)
        if lease.dns:
            os.makedirs(f"/etc/netns/{NETNS}", exist_ok=True)
            with open(f"/etc/netns/{NETNS}/resolv.conf", "w") as fh:
                for d in lease.dns:
                    fh.write(f"nameserver {d}\n")
                if lease.domain:
                    fh.write(f"search {lease.domain}\n")

    def flush(self):
        sh(f"ip addr flush dev {self.nic}; ip route flush table main", ns=NETNS)

    def teardown_ns(self, quiet=False):
        """Services off, the NIC back in the main namespace, networkd reconfigures it."""
        sh(f"ip netns del {GUEST_NS} 2>/dev/null")          # phase V: the second VLAN lives in its own namespace
        for u in ("rig-cli-svc", "rig-cli-hold", "rig-cli-iperf"):
            stop_unit(u)
        if os.path.exists(f"/run/netns/{NETNS}"):
            sh("for i in $(ip -o link show type vlan | awk -F': ' '{print $2}' | cut -d@ -f1); do ip link del $i; done", ns=NETNS)
            sh(f"ip link set {self.nic} down; ip addr flush dev {self.nic}", ns=NETNS)
            sh(f"ip netns exec {NETNS} ip link set {self.nic} netns 1")
            sh(f"ip netns del {NETNS}")
        shutil.rmtree(f"/etc/netns/{NETNS}", ignore_errors=True)
        sh(f"ip link set {self.nic} up; networkctl reconfigure {self.nic}")
        time.sleep(3)

    def restored(self):
        want = NET["nodes"][self.node][self.nic].split("/")[0]
        rc, out = sh(f"ip -4 -o addr show dev {self.nic}")
        return want in out, f"{self.nic} carries {want}" if want in out else f"{self.nic}: {out or 'no address'}"


if __name__ == "__main__":
    print(__doc__)


def lease_retry(ifname, mac, hostname=None, ns=None, total=120, per_try=4, params=None):
    """DISCOVER/REQUEST until a lease arrives (Kea HA needs a while after start). Returns (lease, seconds)."""
    import dhcpc
    t0 = time.time()
    last = None
    while time.time() - t0 < total:
        try:
            with in_ns(ns):
                return dhcpc.discover_request(ifname, mac, hostname=hostname, timeout=per_try, **({"params": params} if params else {})), time.time() - t0
        except dhcpc.DhcpError as ex:
            last = ex
            time.sleep(2)
    raise dhcpc.DhcpError(f"no lease for {mac} after {total}s: {last}")


# ================================================================== probers
def fine_gaps(replies, threshold=0.1):
    """[(time of the last reply before the gap, gap length)] for the gaps between consecutive reply times above `threshold` seconds."""
    return [(a, b - a) for a, b in zip(replies, replies[1:]) if b - a > threshold]


def fine_summary(replies, sent, interval):
    """One line: the replies against the probes sent, and the longest gap (never below the probe interval)."""
    gaps = fine_gaps(replies, threshold=max(0.1, 3 * interval))
    worst = max((g for _, g in gaps), default=0.0)
    return f"{len(replies)} of {sent} replies at {int(interval * 1000)} ms, longest gap {worst:.2f} s" + (f", gaps {[(round(a - replies[0], 1), round(g, 2)) for a, g in gaps]}" if gaps else "")


class FineProbe(threading.Thread):
    """A UDP echo every `interval` seconds (20 ms) with a receiver on the same socket: `replies` are the monotonic times of the replies, so the gaps between them are
    the outage of a path to a resolution of about the interval (an HTTP probe with a 1 s timeout cannot say anything under a second)."""

    def __init__(self, ip, port, interval=0.02, ns=None):
        super().__init__(daemon=True)
        self.ip, self.port, self.interval, self.ns, self.go = ip, port, interval, ns, True
        self.replies, self.sent = [], 0

    def run(self):
        with in_ns(self.ns):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(self.interval)
            try:
                nxt = time.monotonic()
                while self.go:
                    try:
                        s.sendto(b"fp", (self.ip, self.port))
                        self.sent += 1
                    except OSError:
                        pass
                    nxt += self.interval
                    while True:
                        left = nxt - time.monotonic()
                        if left <= 0:
                            break
                        s.settimeout(left)
                        try:
                            s.recv(64)
                            self.replies.append(time.monotonic())
                        except OSError:
                            break
            finally:
                s.close()

    def stop(self):
        self.go = False


class Prober(threading.Thread):
    """Call fn() every `interval` seconds on a thread; fn returns a value, or None for 'down'."""

    def __init__(self, fn, interval=0.25, ns=None):
        super().__init__(daemon=True)
        self.fn, self.interval, self.ns, self.go = fn, interval, ns, True
        self.records = []                       # (monotonic time, value or None)

    def run(self):
        with in_ns(self.ns):
            while self.go:
                t0 = time.monotonic()
                try:
                    v = self.fn()
                except Exception:               # noqa: BLE001
                    v = None
                self.records.append((t0, v))
                time.sleep(max(0.0, self.interval - (time.monotonic() - t0)))

    def stop(self):
        self.go = False

    def outages(self):
        """[(start offset, length in s)] of runs of None."""
        out, start = [], None
        t_first = self.records[0][0] if self.records else 0
        for t0, v in self.records:
            if v is None and start is None:
                start = t0
            elif v is not None and start is not None:
                out.append((start - t_first, t0 - start))
                start = None
        if start is not None and self.records:
            out.append((start - t_first, self.records[-1][0] - start))
        return out

    def values(self):
        return [v for _, v in self.records if v is not None]


def pair_now(ctx, d, tag="pair"):
    """Q-HA-28 (option Z): a new pair is not paired, so the standby's Kea is held and the overlay is off. A rig pair is paired the way an operator does it:
    both nodes run `dmzctl ha pair --yes` at about the same time (the guard stopped meanwhile, as L2), then one more apply renders the paired state
    (inner addresses, overlay, the standby's Kea running). Returns True when the pair is pinned and the apply after it succeeded. The nodes meet at a
    barrier on the coordinator's kv so that neither waits the pairing timeout for a peer that is still applying."""
    me = ctx.node
    peer = {"hosta": "hostb", "hostb": "hosta", "sa-a": "sa-b", "sa-b": "sa-a"}.get(me, "hostb" if me == "hosta" else "hosta")
    if ctx.sy:
        for _ in range(8):
            try:
                ctx.sy.put(f"{tag}.ready.{me}", "1")
                break
            except OSError:
                time.sleep(3)
        end = time.time() + 420
        while time.time() < end:
            try:
                if ctx.sy.get(f"{tag}.ready.{peer}", timeout=10) is not None:
                    break
            except OSError:
                time.sleep(2)
    sh("systemctl stop dmz-ha-guard.service")                 # the pair socket is the heartbeat's
    rc, out = d.dmzctl(["ha", "pair", "--yes", "--timeout", "120"], timeout=200)
    print(f"--- {tag}: dmzctl ha pair on {me}: rc={rc}\n{out[-400:]}", flush=True)
    sh("systemctl start dmz-ha-guard.service")
    if rc:
        return False
    rc2, out2, _ = d.ansible()
    print(f"--- {tag}: apply after pairing on {me}: rc={rc2}", flush=True)
    return rc2 == 0
