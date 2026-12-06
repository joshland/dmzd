#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rig 1b, hosta-2 only: a REAL `dmzctl host takeover` with a competing service on port 53 (R-CLI-52, R-CLI-53, R-CLI-67, R-CLI-68). Stdlib only, root.
Workflow rig-1b-takeover.yml: migrate_flow.py install, then

    takeover_flow.py build      build THIS commit's dmzctl and dmzd, install them over /usr/bin (the packaged ones are kept as *.pkg)
    takeover_flow.py run        the scenarios T0.* (a missing HA secret file: refused, nothing changed), T1.* (dnsmasq on port 53) and T2.* (a stock Arch box with systemd-resolved,
                                socket-activated); SAFETY FIRST: the takeover renumbers the node under its own CI runner

Safety: (a) a systemd timer (rig-takeover-safety, 35 min: it covers both scenarios) runs /var/lib/dmz-rig/takeover-safety.sh, which restores the node whatever happens to this process;
(b) the config is the draft of `dmzctl host adopt` (ens18 keeps its address, gateway and ssh), with the NIC names kept (no rename under the runner);
(c) a try/finally cleanup, and the LAST check T1.end.reachable fails the run if the node lost its address, default route or the CI server;
(d) every systemctl and dmzctl call has a timeout.
Every check prints `TEST <id> PASS|FAIL <detail>`; exit 1 if any failed.
"""
import json
import os
import re
import subprocess
import sys
import time

WORK = "/var/lib/dmz-rig"
STATE = WORK + "/takeover-state.json"
SAFETY = WORK + "/takeover-safety.sh"
SAFETY_UNIT = "rig-takeover-safety"
CFG = "/etc/dmz/gateway.yml"
WAN, LAN = "ens18", "ens19"
ROLLBACK = "/usr/lib/dmz/takeover-rollback.sh"
MANIFEST = "/var/lib/dmz/takeover-suppressed.json"
TIMER = "dmz-takeover-rollback"
BINS = ("dmzctl", "dmzd", "dmzd-webbs")    # webbs too: `provision start` writes flags the packaged webbs may not know yet (run 1328)
results = []
lines = []                                  # every TEST line, in order
RESULTS_FILE = "/var/lib/dmz-rig/takeover-results.log"


def rec(tid, res, detail=""):
    results.append((tid, res))
    line = f"TEST {tid} {res} {detail}"
    lines.append(line)
    print(line, flush=True)
    try:                                    # kept on the node too: a takeover can cut the runner's connection and the log lines of that time are lost (run 744)
        os.makedirs(os.path.dirname(RESULTS_FILE), exist_ok=True)
        with open(RESULTS_FILE, "a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def repeat_results():
    """Printed last, when the network is back: the runner uploads the log in batches and lost everything written while the takeover held the network (run 744)."""
    print("=== RESULTS (repeated: the log lines written during a takeover may be lost) ===", flush=True)
    for l in lines:
        print(l[:700], flush=True)
    print("=== END RESULTS ===", flush=True)


def ok(tid, cond, good, bad):
    rec(tid, "PASS" if cond else "FAIL", good if cond else bad)
    return bool(cond)


def sh(cmd, timeout=60):
    """(rc, output). A timeout is rc 124; a missing program is rc 127. Never raises."""
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    except OSError as e:
        return 127, str(e)


def cmd_detail(cmd, rc, out):
    """What a failure prints: the command, its rc and the last 300 characters of its output."""
    c = cmd if isinstance(cmd, str) else " ".join(cmd)
    return f"cmd={c!r} rc={rc} out=...{out[-300:]!r}"


# ---- pure parts (tests/test_rig_takeover_flow.py) ----

SS_RE = re.compile(r"^(?P<proto>\S+)\s+\S+\s+\d+\s+\d+\s+(?P<local>\S+)\s+\S+(?:\s+users:\((?P<users>.*)\))?\s*$")
USER_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def parse_ss(text):
    """Listeners of `ss -H -lunpt 'sport = :53'`: [{proto, local, procs: [(name, pid)]}]."""
    out = []
    for line in text.splitlines():
        m = SS_RE.match(line.strip())
        if not m:
            continue
        procs = [(n, int(p)) for n, p in USER_RE.findall(m.group("users") or "")]
        out.append({"proto": m.group("proto"), "local": m.group("local"), "procs": procs})
    return out


def holders(text):
    """The sorted process names that hold a listener in ss output."""
    return sorted({n for l in parse_ss(text) for n, _ in l["procs"]})


def dns_off(text):
    return bool(re.search(r"^\s*dns:\s*\{\s*enabled:\s*false\s*\}", text, flags=re.M)) or bool(re.search(r"^\s*dns:\s*false\s*$", text, flags=re.M))


def edit_draft(text, wan=WAN, lan=LAN):
    """Make the `dmzctl host adopt` draft safe to take over on a node that is under a CI runner (R-CLI-52): keep the NIC names (the draft renames them to
    wan0/lan0, which the apply refuses without --rename-links), keep ssh open on the WAN, no DHCP server on the shared LAN, DNS on. Returns (text, notes)."""
    notes = []
    t = re.sub(r"^(\s+name:\s*)wan0\b", r"\g<1>" + wan, text, flags=re.M)
    t = re.sub(r"^(\s+name:\s*)lan0\b", r"\g<1>" + lan, t, flags=re.M)
    if t != text:
        notes.append(f"names kept: {wan}, {lan}")
    t2 = re.sub(r"^(\s+wan_to_local:\s*)\[icmp\]\s*$", r"\g<1>[icmp, ssh]", t, flags=re.M)
    if t2 != t:
        notes.append("wan_to_local gets ssh")
    t = t2
    t2 = re.sub(r"^(\s+dhcp:\s*)\{range:[^}]*\}", r"\g<1>{enabled: false}", t, flags=re.M)
    if t2 != t:
        notes.append("lan dhcp off")
    t = t2
    if dns_off(t):
        t = re.sub(r"dns:\s*\{\s*enabled:\s*false\s*\}", "dns: {enabled: true}", t)
        notes.append("dns enabled")
    return t, notes


RESOLVED_SERVICE = "systemd-resolved.service"


def parse_unit_files(text):
    """{unit: state} from `systemctl list-unit-files 'systemd-resolved*' --no-legend`."""
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2 and "." in f[0]:
            out[f[0]] = f[1]
    return out


def resolved_sockets(probe):
    """{socket unit: {active, enabled}} of the systemd-resolved sockets that exist (R-CLI-68: socket activation restarts a stopped service)."""
    names = parse_unit_files(probe("systemctl list-unit-files 'systemd-resolved*' --no-legend")[1])
    return {u: {"active": probe(f"systemctl is-active {u}")[1].strip(), "enabled": probe(f"systemctl is-enabled {u}")[1].strip()}
            for u in sorted(names) if u.endswith(".socket")}


def record_state(probe):
    """The original states, before anything changes. probe(command string) -> (rc, out)."""
    def one(c):
        return probe(c)[1].strip()
    return {
        "resolved_active": one("systemctl is-active systemd-resolved"),
        "resolved_enabled": one("systemctl is-enabled systemd-resolved"),
        "dnsmasq_installed": probe("pacman -Q dnsmasq")[0] == 0,
        "dnsmasq_enabled": one("systemctl is-enabled dnsmasq"),
        "dmzd_active": one("systemctl is-active dmzd"),
        "nm_installed": probe("systemctl cat NetworkManager.service")[0] == 0,
        "networkd_active": one("systemctl is-active systemd-networkd"),
        "resolv_link": one("readlink /etc/resolv.conf"),
        "resolved_sockets": resolved_sockets(probe),
    }


def restore_commands(st):
    """The shell lines that put the recorded states back (the safety script and the cleanup). Best effort: each ends with `|| true`."""
    c = ["systemctl unmask dnsmasq 2>/dev/null || true", "systemctl disable --now dnsmasq 2>/dev/null || true"]
    if not st.get("dnsmasq_installed"):
        c.append("pacman -R --noconfirm dnsmasq 2>/dev/null || true")
    elif st.get("dnsmasq_enabled") == "enabled":
        c.append("systemctl enable dnsmasq 2>/dev/null || true")
    if st.get("resolv_link"):
        c.append(f"rm -f /etc/resolv.conf && ln -s '{st['resolv_link']}' /etc/resolv.conf || true")
    socks = st.get("resolved_sockets") or {}
    for u in sorted(socks):       # the takeover test masks them (runtime) to keep the stub down
        c.append(f"systemctl unmask --runtime {u} 2>/dev/null || true")
    c.append("systemctl unmask --runtime systemd-resolved 2>/dev/null || true")
    if st.get("resolved_enabled") in ("masked", "masked-runtime"):
        c.append("systemctl mask systemd-resolved 2>/dev/null || true")
    else:
        c.append("systemctl unmask systemd-resolved 2>/dev/null || true")
        for u in sorted(socks):
            if socks[u].get("enabled") == "enabled":
                c.append(f"systemctl enable {u} 2>/dev/null || true")
            elif socks[u].get("enabled") in ("masked", "masked-runtime"):
                c.append(f"systemctl mask {u} 2>/dev/null || true")
        if st.get("resolved_enabled") == "enabled":
            c.append("systemctl enable systemd-resolved 2>/dev/null || true")
        if st.get("resolved_active") == "active":
            for u in sorted(socks):
                if socks[u].get("active") == "active":
                    c.append(f"systemctl start {u} 2>/dev/null || true")
            c.append("systemctl restart systemd-resolved 2>/dev/null || true")
    if st.get("dmzd_active") != "active":
        c.append("systemctl disable --now dmzd 2>/dev/null || true")
    return c


def safety_script(st):
    """/var/lib/dmz-rig/takeover-safety.sh: whatever happened to the run, the node goes back (the R-CLI-52 rollback script first)."""
    lines = ["#!/bin/sh", f"exec >>{WORK}/takeover-safety.log 2>&1", "date; echo 'rig takeover safety net fired'",
             f"systemctl stop dmz-takeover-run.service {TIMER}.timer {TIMER}.service 2>/dev/null || true",
             f"[ -f {ROLLBACK} ] && sh {ROLLBACK}",
             "systemctl disable --now dnsdist.service 2>/dev/null || true",
             "nft delete table inet dmz 2>/dev/null || true"]
    lines += restore_commands(st)
    lines += ["rm -f /etc/dmz/gateway.yml /var/lib/dmz/managed /var/lib/dmz/takeover-suppressed.json /var/lib/dmz/takeover-suppressed.units /var/lib/dmz/takeover-status.json",
              "for b in dmzctl dmzd dmzd-webbs; do [ -f /usr/bin/$b.pkg ] && mv -f /usr/bin/$b.pkg /usr/bin/$b; done", "exit 0"]
    return "\n".join(lines) + "\n"


def resolved_pids(ss_text):
    return sorted({p for l in parse_ss(ss_text) for n, p in l["procs"] if n.startswith("systemd-resolve")})


def resolved_evidence(sh_=None):
    """What a failure needs to show about systemd-resolved: who holds port 53 (pids) and every systemd-resolved unit."""
    sh_ = sh_ or sh
    _, ss = sh_("ss -H -lunpt 'sport = :53'", 15)
    _, lu = sh_("systemctl list-units 'systemd-resolved*' --all --no-legend", 15)
    return f"resolved_pids={resolved_pids(ss)} holders={holders(ss)} units={lu[-400:]!r}"


def free_resolved_stub(sh_=None, sleep=None, tries=5):
    """Stop systemd-resolved so that its stub no longer holds port 53 (T1.dnsmasq setup). The sockets first (they restart the service on a request, e.g. from
    systemd-networkd), then the service; verify with ss; if still held, mask --runtime and stop again. Returns (freed, detail); the detail always has the evidence."""
    sh_ = sh_ or sh
    sleep = sleep or time.sleep
    log = []

    def run(c, t=30):
        rc, out = sh_(c, t)
        log.append(f"{c!r} rc={rc} out=...{out[-200:]!r}")
        return rc, out

    def held():
        _, ss = sh_("ss -H -lunpt 'sport = :53'", 15)
        return "systemd-resolve" in holders(ss), resolved_pids(ss)

    _, lf = run("systemctl list-unit-files 'systemd-resolved*' --no-legend")
    names = parse_unit_files(lf)
    socks = sorted(u for u in names if u.endswith(".socket"))
    _, pid_before = held()
    if socks:
        run("systemctl stop " + " ".join(socks))
    run("systemctl stop " + RESOLVED_SERVICE)
    masked = False
    is_held = True
    pids = pid_before
    for phase in (0, 1):
        for i in range(tries):
            is_held, pids = held()
            if not is_held:
                break
            sleep(1)
        if not is_held or phase:
            break
        masked = True
        run("systemctl mask --runtime " + " ".join(socks + [RESOLVED_SERVICE]))
        if socks:
            run("systemctl stop " + " ".join(socks))
        run("systemctl stop " + RESOLVED_SERVICE)
    ev = resolved_evidence(sh_)
    return (not is_held), f"freed={not is_held} masked_runtime={masked} pid_before={pid_before} pid_after={pids} {ev} cmds={log}"


def net_snapshot(addr_json, route_json):
    """{addrs: sorted IPv4 prefixes, default: sorted (gateway, dev)} from `ip -j -4 addr show dev X` and `ip -j route show default`."""
    addrs = sorted(f"{a['local']}/{a['prefixlen']}" for l in json.loads(addr_json or "[]") for a in l.get("addr_info", []) if a.get("family") == "inet")
    dflt = sorted((r.get("gateway", ""), r.get("dev", "")) for r in json.loads(route_json or "[]") if r.get("dst") == "default")
    return {"addrs": addrs, "default": dflt}


def same_net(a, b):
    """The WAN (management) side is as it was: its addresses and its own default routes. A default on another link is not compared: rig 1b shares rig 1's
    LAN segment, so a rig-1 node left serving DHCP there gives ens19 a lease and a default via 192.168.17.1 that comes and goes (run 1293)."""
    def wan(d):
        return [r for r in d["default"] if r[1] == WAN]
    return a["addrs"] == b["addrs"] and wan(a) == wan(b)


# T0: the field incident of 2026-11-21 (a takeover that failed at the apply for want of ha/sync.key, after NetworkManager was off). R-CLI-52 F1 refuses it now.
SECRET_KEYS = ("auth_pass_file", "sync_key_file")
WATCH_UNITS = ("systemd-networkd", "systemd-resolved", "NetworkManager", "sshd", "dmzd", "dnsdist", "kea-dhcp4", "keepalived", "nftables")


def absent_secrets(text, tag="rig-t0-absent"):
    """Point the HA secret files of a config (ha.auth_pass_file, ha.sync_key_file) at names that do not exist: (text, [paths]). Only those two keys change."""
    paths = []

    def one(m):
        p = f"/etc/dmz/ha/{tag}-{m.group(2).replace('_file', '').replace('_', '-')}"
        paths.append(p)
        return f"{m.group(1)}{m.group(2)}: {p}"
    t = re.sub(r"^(\s+)(" + "|".join(SECRET_KEYS) + r"):\s*\S+[ \t]*$", one, text, flags=re.M)
    return t, paths


def diff_states(before, after):
    """The differences between two {name: value} records, as readable lines; [] when nothing changed."""
    return [f"{k}: {before.get(k)!r} -> {after.get(k)!r}" for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]


def secret_refused(rc, out, paths):
    """(ok, why): the takeover refused before it changed anything and named every missing secret file."""
    if rc == 0:
        return False, "the takeover was accepted (rc 0)"
    if "nothing was changed" not in out:
        return False, "the refusal does not say that nothing was changed"
    missing = [p for p in paths if p not in out]
    if missing:
        return False, f"the refusal does not name {missing}"
    return True, "refused before any change, naming " + ", ".join(paths)


# ---- the node ----

def snapshot():
    _, a = sh(f"ip -j -4 addr show dev {WAN}", 15)
    _, r = sh("ip -j route show default", 15)
    try:
        return net_snapshot(a, r)
    except (ValueError, KeyError):
        return {"addrs": [], "default": []}


def ci_target():
    """(url, host, ip): the CI server, resolved once before anything changes, so the reachability check tests the path and not the new DNS."""
    url = os.environ.get("CI_URL", "https://git.ashbyte.com")
    host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
    rc, out = sh(f"getent ahostsv4 {host}", 15)
    ip = out.split()[0] if rc == 0 and out else ""
    return url, host, ip


def reach(target):
    url, host, ip = target
    port = "443" if url.startswith("https") else "80"
    c = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20"]
    if ip:
        c += ["--resolve", f"{host}:{port}:{ip}"]
    rc, out = sh(c + [url], 30)
    return rc == 0 and out.strip() == "200", cmd_detail(c + [url], rc, out)


def route_watch():
    """report-106: record every route, address and link event while a rollback runs (`ip -ts monitor`), to see what removes the default route."""
    try:
        return subprocess.Popen(["ip", "-ts", "monitor", "route", "address", "link"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except OSError:
        return None


def route_watch_end(p, tag, settle=20):
    """Keep recording for `settle` s after the check, then log the events about the WAN or a default route, also to the journal (Loki keeps them when
    the job log is lost, run 1302), and the default routes at the end."""
    if p is None:
        return
    time.sleep(settle)
    p.terminate()
    try:
        out, _ = p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        out = ""
    lines = [ln for ln in (out or "").splitlines() if WAN in ln or "default" in ln][:80]
    _, now = sh("ip route show default", 15)
    for ln in lines + [f"default routes {settle}s after the check: {now.strip()!r}"]:
        print(f"note: {tag} monitor: {ln}", flush=True)
        subprocess.run(["logger", "-t", "rig-route-watch", f"{tag}: {ln}"], check=False)


def node_ok(orig, target):
    s = snapshot()
    good, d = reach(target)
    return same_net(s, orig) and good, f"net={s} orig={orig} reach: {d}"


def active(u):
    return sh(f"systemctl is-active {u}", 15)[1].strip()


def enabled(u):
    return sh(f"systemctl is-enabled {u}", 15)[1].strip()


def port53(want, tries=10):
    out = ""
    for _ in range(tries):
        _, out = sh("ss -H -lunpt 'sport = :53'", 15)
        if want in holders(out):
            return True, f"holders={holders(out)}"
        time.sleep(1)
    return False, f"holders={holders(out)} ss={out[-200:]!r}"


def dmzctl(*a, timeout=120):
    c = ["dmzctl", "-c", CFG, *a]
    rc, out = sh(c, timeout)
    return rc, out, cmd_detail(c, rc, out)


def build():
    rc, out = sh("pacman -S --needed --noconfirm go", 900)
    rec("B1.go", "PASS" if rc == 0 else "FAIL", cmd_detail("pacman -S go", rc, out))
    if rc:
        return
    for b in BINS:
        p = f"/usr/bin/{b}"
        if os.path.exists(p) and not os.path.exists(p + ".pkg"):
            os.replace(p, p + ".pkg")
    env = dict(os.environ, CGO_ENABLED="0", GOFLAGS="-buildvcs=false", HOME=os.environ.get("HOME", "/root"))
    for b in BINS:
        try:
            p = subprocess.run(["go", "build", "-o", f"/usr/bin/{b}", f"./cmd/{b}"], capture_output=True, text=True, timeout=1200, env=env)
            rc, out = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            rc, out = 124, "timeout"
        rec(f"B2.{b}", "PASS" if rc == 0 else "FAIL", cmd_detail(f"go build ./cmd/{b}", rc, out))
    rc, out = sh("dmzctl --version", 15)
    rec("B3.version", "PASS" if rc == 0 else "FAIL", out[:120])


# ---- the scenario ----

def arm_safety(st):
    os.makedirs(WORK, exist_ok=True)
    with open(STATE, "w") as fh:
        json.dump(st, fh, indent=1)
    with open(SAFETY, "w") as fh:
        fh.write(safety_script(st))
    os.chmod(SAFETY, 0o755)
    sh(f"systemctl stop {SAFETY_UNIT}.timer", 15)
    rc, out = sh(["systemd-run", f"--unit={SAFETY_UNIT}", "--on-active=35m", "/bin/sh", SAFETY], 20)
    ok("T1.safety", rc == 0, f"safety net armed: {SAFETY_UNIT} fires in 35 min", cmd_detail("systemd-run safety", rc, out))
    return rc == 0


def restore_state(st):
    """Brings the node back to the recorded state (between the scenarios and in the cleanup): dnsmasq, dmzd, the takeover, resolved and its sockets, resolv.conf."""
    if enabled("dnsmasq") == "masked":
        sh("systemctl unmask dnsmasq", 30)
    if active(TIMER + ".timer") == "active":
        sh("dmzctl host rollback", 120)
    sh(f"systemctl stop {TIMER}.timer {TIMER}.service dmz-takeover-run.service", 30)
    if os.path.exists(ROLLBACK):
        sh(f"sh {ROLLBACK}", 120)
    sh("systemctl disable --now dnsdist.service", 30)
    sh("nft delete table inet dmz", 15)
    for c in restore_commands(st):
        sh(c, 300)
    for f in (CFG, "/var/lib/dmz/managed", MANIFEST, "/var/lib/dmz/takeover-suppressed.units", "/var/lib/dmz/takeover-status.json"):
        try:
            os.remove(f)
        except OSError:
            pass


def cleanup(st, clean):
    """Always runs. Brings the node back; `clean` is whether the run ended without an uncaught error."""
    print("cleanup: restoring the node", flush=True)
    restore_state(st)
    for b in BINS:
        p = f"/usr/bin/{b}"
        if os.path.exists(p + ".pkg"):
            os.replace(p + ".pkg", p)
    if clean:
        sh(f"systemctl stop {SAFETY_UNIT}.timer", 15)   # only a clean end disarms the net


def scenario(st, orig, target):
    # T1.pre: nothing is stopped or disabled here
    _, nm = sh("systemctl is-active NetworkManager", 15)
    _, ss = sh("ss -H -lunpt 'sport = :53'", 15)
    have = bool(orig["addrs"]) and bool(orig["default"])
    ok("T1.pre", have, f"state={st} nm_active={nm.strip()} port53={holders(ss)} {WAN}={orig['addrs']} default={orig['default']} ci_ip={target[2]}",
       f"{WAN} has no address or no default route: {orig}")
    if not have:
        return
    # T1.dnsmasq
    rc, out = sh("pacman -S --needed --noconfirm dnsmasq", 600)
    if not ok("T1.dnsmasq.install", rc == 0, "dnsmasq installed", cmd_detail("pacman -S dnsmasq", rc, out)):
        return
    if "systemd-resolve" in holders(ss) or st["resolved_active"] == "active":
        _, up = sh("cat /run/systemd/resolve/resolv.conf", 15)
        if st["resolv_link"] and up:
            sh("rm -f /etc/resolv.conf", 15)
            with open("/etc/resolv.conf", "w") as fh:
                fh.write(up + "\n")        # a plain copy of the upstream, as the takeover does (R-APPLY-39)
        freed, fd = free_resolved_stub()
        print("note: systemd-resolved stop attempted: " + fd, flush=True)
        if not ok("T1.dnsmasq.free", freed, "systemd-resolved no longer holds port 53: " + fd, "systemd-resolved still holds port 53: " + fd):
            return
    rc, out = sh("systemctl enable --now dnsmasq", 60)
    good, d = port53("dnsmasq")
    ok("T1.dnsmasq", rc == 0 and good, f"dnsmasq active and holds port 53 {d}", cmd_detail("enable --now dnsmasq", rc, out) + " " + d + " " + resolved_evidence())
    if not good:
        return
    # T1.config
    if not make_config("T1.config"):
        return
    # T1.check
    rc, out, d = dmzctl("host", "check", timeout=60)
    rows53 = [l for l in out.splitlines() if "53" in l and "dnsmasq" in l]
    fixes = [l for l in out.splitlines() if l.strip().startswith("FIX") and "NetworkManager" not in l]
    ok("T1.check", bool(rows53) and "warn" in rows53[0] and "will stop" in rows53[0] and not fixes,
       f"port 53 row: {rows53[0].strip()[:200] if rows53 else ''}", d + f" rows53={rows53} fixes={fixes}")
    # T1.keep
    before = {"networkd": active("systemd-networkd"), "dnsmasq": active("dnsmasq")}
    rc, out, d = dmzctl("host", "takeover", "--keep", "dnsmasq.service", "--window", "3", timeout=120)
    after = {"networkd": active("systemd-networkd"), "dnsmasq": active("dnsmasq")}
    timer = active(TIMER + ".timer")
    ok("T1.keep", rc != 0 and "dnsmasq" in out and timer != "active" and after == before and before["dnsmasq"] == "active",
       f"refused at F1 naming dnsmasq, nothing changed (timer={timer}, {after})", d + f" timer={timer} before={before} after={after}")
    if after["dnsmasq"] != "active":
        return
    # T1.take1
    rc, out, d = dmzctl("host", "takeover", "--window", "3", timeout=900)
    if not ok("T1.take1.rc", rc == 0 and "suppressed dnsmasq.service" in out, "takeover rc 0, output names `suppressed dnsmasq.service`", d):
        return
    good, d53 = port53("dnsdist", 15)
    man = ""
    if os.path.exists(MANIFEST):
        with open(MANIFEST) as fh:
            man = fh.read()
    _, sout, _ = dmzctl("host", "status", timeout=30)
    nok, nd = node_ok(orig, target)
    ok("T1.take1", active("dnsmasq") != "active" and enabled("dnsmasq") == "disabled" and good and "dnsmasq" in man and ("done" in sout or "confirmed" in sout) and nok,
       "dnsmasq inactive+disabled, dnsdist holds port 53, manifest names dnsmasq, status done, node reachable",
       f"dnsmasq={active('dnsmasq')}/{enabled('dnsmasq')} {d53} manifest={man[:150]!r} status={sout[-200:]!r} {nd}")
    # T1.rollback
    watch = route_watch()
    t0 = time.time()
    rc, out, d = dmzctl("host", "rollback", timeout=120)
    dt = time.time() - t0
    good, d53 = port53("dnsmasq", 15)
    nrc, _ = sh("nft list table inet dmz", 15)
    _, sout, _ = dmzctl("host", "status", timeout=30)
    nok, nd = node_ok(orig, target)
    ok("T1.rollback", rc == 0 and dt < 60 and active("dnsmasq") == "active" and enabled("dnsmasq") == "enabled" and good and nrc != 0 and nok,
       f"rollback rc 0 in {dt:.0f}s, dnsmasq active+enabled and holds port 53, table inet dmz gone, address and route unchanged",
       d + f" took={dt:.0f}s dnsmasq={active('dnsmasq')}/{enabled('dnsmasq')} {d53} nft_rc={nrc} {nd}")
    # R-CLI-54 lists rolled-back as a state; runRollback (R-CLI-53) does not rewrite the status file today, so this check may fail on its own: that is the finding
    ok("T1.rollback.status", "rolled-back" in sout and "waiting for" not in sout, "host status says rolled-back", f"status={sout[-300:]!r}")
    route_watch_end(watch, "T1.rollback")
    # T1.take2
    rc, out, d = dmzctl("host", "takeover", "--window", "3", timeout=900)
    if not ok("T1.take2.rc", rc == 0 and "suppressed dnsmasq.service" in out, "second takeover rc 0, suppressed dnsmasq again", d):
        return
    crc, _, cd = dmzctl("host", "confirm", timeout=120)
    _, sout, _ = dmzctl("host", "status", timeout=30)
    good, d53 = port53("dnsdist", 15)
    ok("T1.take2", crc == 0 and enabled("dnsmasq") == "masked" and active("dnsmasq") != "active" and good and ("done" in sout or "confirmed" in sout),
       "confirm rc 0, dnsmasq masked and inactive, dnsdist holds port 53, status done",
       cd + f" dnsmasq={active('dnsmasq')}/{enabled('dnsmasq')} {d53} status={sout[-200:]!r}")
    # the code has no refusal after a confirm: a repeat takeover is idempotent (TestTakeover_RCLI68_SecondRunIsIdempotent): rc 0, nothing suppressed again
    rc, out, d = dmzctl("host", "takeover", "--window", "3", timeout=900)
    ok("T1.take3.idempotent", rc == 0 and "suppressed" not in out and enabled("dnsmasq") == "masked",
       "a repeat takeover: rc 0, nothing suppressed again, dnsmasq still masked", d)
    if rc == 0:
        dmzctl("host", "confirm", timeout=120)
    rc, out, d = dmzctl("doctor", "--no-probe", timeout=120)
    bad = [l for l in out.splitlines() if "account.installer" in l or "account.probe" in l]
    ok("T1.doctor", not bad, "dmzctl doctor: no installer or probe account finding", d + f" bad={bad}")


def node_state():
    """What a refused takeover must not change: the WAN address and default route, the NIC names, the units that a takeover stops or starts, the dmz
    ruleset, the takeover timer and status."""
    s = snapshot()
    st = {"addrs": " ".join(s["addrs"]), "default": repr(s["default"]), "links": " ".join(sorted(os.listdir("/sys/class/net")))}
    for u in WATCH_UNITS:
        st[u] = active(u)
    st["nft inet dmz"] = "present" if sh("nft list table inet dmz", 15)[0] == 0 else "absent"
    st[TIMER + ".timer"] = active(TIMER + ".timer")
    st["takeover status"] = "present" if os.path.exists("/var/lib/dmz/takeover-status.json") else "absent"
    return st


def scenario_secret(src="."):
    """T0: an HA config whose secret files are missing. `host check` names them as FIX rows and `host takeover` refuses before it changes anything.
    The config is the migrator's HA conversion of the rig fixture with this node's MACs (migrate_flow.py), its two secret paths pointed at files that
    do not exist. If host check does not name them, the takeover is NOT run: a takeover that goes ahead would renumber the node to the fixture's addresses."""
    import migrate_flow as M
    work = WORK + "/t0"
    os.makedirs(work, exist_ok=True)
    _, raw = sh("ip -j link show", 15)
    try:
        macs = M.nic_macs(raw)
    except ValueError:
        macs = {}
    need = [n for n in ("ens18", "ens19", "ens20") if n not in macs]
    if not ok("T0.nics", not need, f"ens18, ens19, ens20 present ({len(macs)} ethernet NICs)", f"missing NICs {need} in {sorted(macs)}"):
        return
    c = ["dmzctl", "migrate", "opnsense", "--in", os.path.join(src, M.FIXTURE), "--out", work, *M.migrate_args(macs, "dedicated")]
    rc, out = sh(c, 120)
    cfg = work + "/gateway.yml"
    try:
        with open(cfg) as fh:
            text, paths = absent_secrets(fh.read())
    except OSError as e:
        rec("T0.config", "FAIL", f"{e}: " + cmd_detail(c, rc, out))
        return
    with open(cfg, "w") as fh:
        fh.write(text)
    present = [p for p in paths if os.path.exists(p)]
    vrc, vout = sh(["dmzctl", "-c", cfg, "validate"], 60)
    if not ok("T0.config", len(paths) == 2 and not present and vrc == 0, f"HA config with absent secret files {paths} validates",
              f"paths={paths} present={present} " + cmd_detail("dmzctl validate", vrc, vout)):
        return
    rc, out = sh(["dmzctl", "-c", cfg, "host", "check"], 60)
    rows = [l for l in out.splitlines() if l.strip().startswith("FIX") and any(p in l for p in paths)]
    named = all(any(p in l for l in rows) for p in paths)
    if not ok("T0.check", named, "host check names both missing secret files as FIX rows (R-CLI-52 F1)", cmd_detail("host check", rc, out) + f" rows={rows}"):
        return
    before = node_state()
    rc, out = sh(["dmzctl", "-c", cfg, "host", "takeover", "--window", "3"], 120)
    time.sleep(5)                                   # a takeover that went ahead detaches (R-CLI-54): give it time to show
    after = node_state()
    good, why = secret_refused(rc, out, paths)
    changed = diff_states(before, after)
    ok("T0.refused", good and not changed, f"{why}; addresses, default route, NIC names, units, ruleset, timer and status unchanged",
       f"{why}; changed={changed} " + cmd_detail("host takeover", rc, out))
    if rc == 0:                                     # it went ahead: take it back now, do not wait for the window
        sh("dmzctl host rollback", 120)


def make_config(tid):
    """`dmzctl host adopt --write --force`, the same edit_draft, validate. True when the config validates with dns on."""
    rc, out = sh(["dmzctl", "-c", CFG, "host", "adopt", "--write", "--force"], 60)
    try:
        with open(CFG) as fh:
            text = fh.read()
    except OSError as e:
        rec(tid, "FAIL", f"{e}: " + cmd_detail("host adopt --write --force", rc, out))
        return False
    text, notes = edit_draft(text)
    with open(CFG, "w") as fh:
        fh.write(text)
    os.chmod(CFG, 0o640)
    vrc, vout, vd = dmzctl("validate", timeout=60)
    good = vrc == 0 and not dns_off(text)
    ok(tid, good, f"adopt draft validates; edits: {notes or 'none'}", vd + f" edits={notes} dns_off={dns_off(text)}\n{text}")
    return good


def resolves(host):
    rc, out = sh(["getent", "hosts", host], 10)
    return rc == 0 and bool(out), cmd_detail(["getent", "hosts", host], rc, out)


def resolv_conf_state():
    p = "/etc/resolv.conf"
    link = os.path.islink(p)
    try:
        with open(p) as fh:
            text = fh.read()
    except OSError as e:
        text = f"<{e}>"
    return link, text


def stub_pre_ok(st, ss, link, target_of):
    """T2.pre: a stock Arch box: resolved active, its stub on 127.0.0.53/54, resolv.conf a symlink into /run/systemd/resolve."""
    stub = any(l["local"].startswith(("127.0.0.53", "127.0.0.54")) and any(n.startswith("systemd-resolve") for n, _ in l["procs"]) for l in parse_ss(ss))
    return st.get("resolved_active") == "active" and stub and link and "/run/systemd/resolve" in target_of


def scenario_stock(st, orig, target):
    """T2.*: the owner's field bug. A stock Arch box (systemd-resolved socket-activated) is taken over with dns on; resolved must stay off (R-CLI-67, R-CLI-68)."""
    _, ss = sh("ss -H -lunpt 'sport = :53'", 15)
    _, tgt = sh("readlink -f /etc/resolv.conf", 15)
    link = os.path.islink("/etc/resolv.conf")
    pre = stub_pre_ok(st, ss, link, tgt)
    ok("T2.pre", pre, f"stock state: resolved {active('systemd-resolved')}/{enabled('systemd-resolved')}, stub held {holders(ss)}, resolv.conf -> {tgt.strip()}",
       f"the node is not a stock Arch box: recorded={st.get('resolved_active')}/{st.get('resolved_enabled')} sockets={st.get('resolved_sockets')} link={link} -> {tgt.strip()} " + resolved_evidence())
    if not pre:
        return
    if not make_config("T2.config"):
        return
    rc, out, d = dmzctl("host", "check", timeout=60)
    rows53 = [l for l in out.splitlines() if "53" in l and "resolve" in l]
    fixes = [l for l in out.splitlines() if l.strip().startswith("FIX") and "NetworkManager" not in l]
    ok("T2.check", bool(rows53) and "ok" in rows53[0].lower() and "free" in rows53[0].lower() and not fixes,
       f"port 53 row ok and says the apply frees it: {rows53[0].strip()[:200] if rows53 else ''}", d + f" rows53={rows53} fixes={fixes}")
    rc, out, d = dmzctl("host", "takeover", "--window", "3", timeout=900)
    good, d53 = port53("dnsdist", 15)
    mention = "systemd-resolved" in out
    if not ok("T2.take", rc == 0 and mention and good, f"takeover rc 0, output names systemd-resolved, dnsdist holds port 53 {d53}",
              d + f" mention={mention} {d53} " + resolved_evidence()):
        return
    time.sleep(20)       # socket re-activation (networkd, a varlink client) shows up within seconds
    _, ss = sh("ss -H -lunpt 'sport = :53'", 15)
    act, en = active("systemd-resolved.service"), enabled("systemd-resolved")
    ok("T2.resolved.stays-off", act != "active" and "systemd-resolve" not in holders(ss) and en in ("disabled", "masked", "masked-runtime"),
       f"20 s after the takeover systemd-resolved is {act}/{en} and holds nothing", f"systemd-resolved is {act}/{en} holders={holders(ss)} " + resolved_evidence())
    link, text = resolv_conf_state()
    names, rd = resolves(target[1])
    ok("T2.resolv", (not link) and "nameserver" in text and names,
       f"/etc/resolv.conf is a regular file with a nameserver and {target[1]} resolves", f"symlink={link} text={text[-200:]!r} {rd}")
    watch = route_watch()
    t0 = time.time()
    rc, out, d = dmzctl("host", "rollback", timeout=120)
    dt = time.time() - t0
    good, d53 = port53("systemd-resolve", 15)
    names, rd = resolves(target[1])
    nok, nd = node_ok(orig, target)
    link, text = resolv_conf_state()
    ok("T2.rollback", rc == 0 and dt < 60 and active("systemd-resolved.service") == "active" and enabled("systemd-resolved") == "enabled" and good and names and nok,
       f"rollback rc 0 in {dt:.0f}s, systemd-resolved active+enabled with its stub on port 53, resolving, address and route unchanged (resolv.conf symlink={link})",
       d + f" took={dt:.0f}s resolved={active('systemd-resolved.service')}/{enabled('systemd-resolved')} {d53} {rd} symlink={link} {nd} " + resolved_evidence())
    route_watch_end(watch, "T2.rollback")
    rc, out, d = dmzctl("host", "takeover", "--window", "3", timeout=900)
    if not ok("T2.take2.rc", rc == 0, "second takeover rc 0", d + " " + resolved_evidence()):
        return
    crc, _, cd = dmzctl("host", "confirm", timeout=120)
    time.sleep(20)
    good, d53 = port53("dnsdist", 15)
    act, en = active("systemd-resolved.service"), enabled("systemd-resolved")
    ok("T2.take2", crc == 0 and act != "active" and en in ("disabled", "masked", "masked-runtime") and good,
       f"confirm rc 0; 20 s later systemd-resolved is {act}/{en}, dnsdist holds port 53", cd + f" resolved={act}/{en} {d53} " + resolved_evidence())


def run():
    if not os.path.exists("/usr/bin/dmzctl"):
        rec("T1.setup", "FAIL", "dmzctl is not installed: run migrate_flow.py install and takeover_flow.py build first")
        return
    os.makedirs(WORK, exist_ok=True)
    st = record_state(lambda c: sh(c, 15))     # before anything changes
    orig = snapshot()
    target = ci_target()
    if not arm_safety(st):
        return
    clean = True
    try:
        try:
            scenario_secret()
        except Exception as e:      # noqa: BLE001
            rec("T0.exception", "FAIL", repr(e))
        good, d = node_ok(orig, target)
        if not ok("T0.end.reachable", good, f"after T0: {WAN} kept its address and default route; the CI server answers", d):
            clean = False
            restore_state(st)
        try:
            scenario(st, orig, target)
        except Exception as e:      # noqa: BLE001: whatever happens, the cleanup runs
            clean = False
            rec("T1.exception", "FAIL", repr(e))
        restore_state(st)           # back to the recorded (stock) state before the second scenario
        good, d = node_ok(orig, target)
        rec("T1.end.reachable", "PASS" if good else "FAIL",
            "original ens18 address and default route, CI server reachable after the T1 restore" if good else d)
        if good:
            try:
                scenario_stock(st, orig, target)
            except Exception as e:      # noqa: BLE001
                clean = False
                rec("T2.exception", "FAIL", repr(e))
        else:
            clean = False
            sh(f"sh {SAFETY}", 300)
    finally:
        cleanup(st, clean)
    good, d = node_ok(orig, target)
    rec("T2.end.reachable", "PASS" if good else "FAIL",
        "original ens18 address and default route, CI server reachable after the cleanup" if good else d)
    if not good:
        sh(f"sh {SAFETY}", 300)      # the net by hand, now; the timer stays armed too
    repeat_results()


def main(argv):
    if len(argv) < 2 or argv[1] not in ("build", "run"):
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        print("takeover_flow: must run as root", file=sys.stderr)
        return 2
    {"build": build, "run": run}[argv[1]]()
    return 1 if any(r == "FAIL" for _, r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
