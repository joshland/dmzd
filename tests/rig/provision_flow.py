#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rig 1b, one node (hostb-2 by default, the workflow input `node`): the takeover-first bring-up of Q-CLI-18 for real (R-CLI-70 to R-CLI-74, R-WEB-65, R-SEC-46, R-CLI-64 rename-back, R-LOG-12).
Workflow rig-1b-provision.yml (concurrency group rig-1b, never beside rig-1b-takeover): migrate_flow.py install, takeover_flow.py build, then

    provision_flow.py run

P2 (first, the failure path): sshd masked, so the auto-confirm's check "sshd" must fail; the rollback runs by itself and the NICs get their old names
    back (ens18 keeps its address and default route; the CI server answers).
P1 (the happy path): `dmzctl takeover --lan ens19 --address 192.168.177.1/24` confirms itself; wan0 and lan0 exist; dmzd runs; provisioning is on
    (webbs listens on 192.168.177.1:8444, the nft opening with the comment dmzd-provision, the installer account); the journal holds the takeover; an
    apply that changes the ruleset keeps the opening (R-WEB-65) and is confirmed; `provision off` removes the opening, webbs and the installer account.
    The cleanup runs the rollback script, which must bring ens18 back by its MAC.
P1.RCLI63.* (after `provision off`, R-CLI-63's other half): gateway.yml edited (ssh off the WAN), `dmzctl apply --window 1`, no confirm. The apply
    says when it rolls back; the edit is live; within the window plus a margin the ruleset has ssh on the WAN again; dmzd's journal says the apply
    was rolled back because it was not confirmed.

P3 (last, only when everything before passed and RIG_REBOOT is "yes" (opt in)): a fresh takeover that confirms itself is KEPT, provisioning off, the
    node rebooted 30 s after the step ends (the job ends green before it). A boot-time unit (rig-reboot-check.service) runs
    `provision_flow.py after-reboot` once: R1.* (a new boot; wan0, which was ens18, has its address and default route and the CI server answers;
    wan0 and lan0 exist; dmzd runs; the dmz ruleset has the same rules as before the reboot; the takeover is still confirmed and nothing rolled
    back), then it restores the node and removes itself. A backstop timer (rig-reboot-backstop.timer, 25 min after the boot) restores the node if the
    check did not finish. The results are in /var/lib/dmz-rig/reboot-results.log; rig-1b-reboot-check.yml (`provision_flow.py reboot-report`,
    dispatched once the node's runner is back) prints them and fails on any FAIL.

Safety: the helpers and the 35 min safety net of takeover_flow.py (its safety script runs the rollback script, which now renames the NICs back);
every check prints `TEST <id> PASS|FAIL <detail>`; exit 1 if any failed.
"""
import json
import os
import re
import sys
import time

import takeover_flow as T

MGMT_IF, MGMT_ADDR, MGMT_IP = T.LAN, "192.168.177.1/24", "192.168.177.1"
PSTATE = "/var/lib/dmz/provision.json"
REBOOT_PRE = T.WORK + "/reboot-pre.json"
REBOOT_RESULTS = T.WORK + "/reboot-results.log"
REBOOT_DIR = T.WORK + "/m2-reboot"              # the flow scripts the boot-time check runs: the runner's checkout may be gone by then
BACKSTOP_SCRIPT = T.WORK + "/reboot-backstop.sh"
CHECK_UNIT, BACKSTOP_UNIT, REBOOT_UNIT = "rig-reboot-check", "rig-reboot-backstop", "rig-m2-reboot"
UNIT_DIR = "/etc/systemd/system"
REBOOT_DELAY_S = 30
BACKSTOP_MIN = 25
SCRIPTS = ("provision_flow.py", "takeover_flow.py", "migrate_flow.py")


WAN_SSH = 'comment "wan ssh"'                 # the rendered rule of wan_to_local: ssh
ANNOUNCE_RE = re.compile(r"rolls back at (\d\d:\d\d:\d\d) unless confirmed")
ROLLBACK_SAID = "rolling back: the apply was not confirmed in time"    # dmzd, R-APPLY-53


def cfg_file():
    """The file that holds `firewall:` (wan_to_local): dmzd.yml once an apply has split the box (R-CFG-58, R-CFG-61; node.yml beside it), else
    gateway.yml (run 1328: the split box had no gateway.yml)."""
    return "/etc/dmz/dmzd.yml" if os.path.exists("/etc/dmz/node.yml") else T.CFG


def without_wan_ssh(cfg):
    """R-CLI-63's edit: ssh taken off the WAN (`wan_to_local: [icmp, ssh]` -> `[icmp]`). None when the config has no such line."""
    new = re.sub(r"^([ \t]*wan_to_local:[ \t]*)\[[ \t]*icmp[ \t]*,[ \t]*ssh[ \t]*\][ \t]*$", r"\g<1>[icmp]", cfg, flags=re.M)
    return new if new != cfg else None


def announced(out):
    """The time the apply says it rolls back at, or "" when it does not say so."""
    m = ANNOUNCE_RE.search(out or "")
    return m.group(1) if m else ""


def rule_comments(nft_text):
    """The sorted rule comments of an nft listing: what the ruleset says it does, without counters or set elements that change by themselves."""
    return sorted(set(re.findall(r'comment "([^"]*)"', nft_text or "")))


def wan_kept(orig, now, dev="wan0"):
    """orig was taken on ens18 before the takeover, now on its new name: the same addresses, and the same default gateways, now on dev."""
    return bool(orig["addrs"]) and orig["addrs"] == now["addrs"] and \
        sorted(g for g, _ in orig["default"]) == sorted(g for g, d in now["default"] if d == dev) and bool(now["default"])


def reboot_units(script_dir=REBOOT_DIR, backstop_min=BACKSTOP_MIN):
    """{path: text}: the boot-time check (once, at the next boot) and the backstop timer that restores the node if the check did not finish."""
    return {
        f"{UNIT_DIR}/{CHECK_UNIT}.service": f"""[Unit]
Description=rig 1b M2: check the confirmed takeover after the reboot, then restore the node (tests/rig/provision_flow.py after-reboot)
Wants=network-online.target
After=network-online.target dmzd.service

[Service]
Type=oneshot
WorkingDirectory={script_dir}
ExecStart=/usr/bin/python3 -u {script_dir}/provision_flow.py after-reboot
TimeoutStartSec=20min

[Install]
WantedBy=multi-user.target
""",
        f"{UNIT_DIR}/{BACKSTOP_UNIT}.service": f"""[Unit]
Description=rig 1b M2: the backstop: restore the node when the after-reboot check did not finish

[Service]
Type=oneshot
ExecStart=/bin/sh {BACKSTOP_SCRIPT}
""",
        f"{UNIT_DIR}/{BACKSTOP_UNIT}.timer": f"""[Unit]
Description=rig 1b M2: the backstop {backstop_min} min after the boot

[Timer]
OnBootSec={backstop_min}min

[Install]
WantedBy=timers.target
""",
    }


def disarm_lines():
    """Shell lines that remove the boot-time check and the backstop (both run them: whichever comes first)."""
    files = " ".join(sorted(reboot_units()))
    return [f"systemctl disable {CHECK_UNIT}.service {BACKSTOP_UNIT}.timer 2>/dev/null || true",
            f"systemctl stop {BACKSTOP_UNIT}.timer 2>/dev/null || true",
            f"rm -f {files}", "systemctl daemon-reload || true"]


def backstop_script(st, units):
    """takeover_flow's safety script, plus what a confirmed takeover leaves (provisioning, persistent masks, dmzd), plus the disarm."""
    lines = [l for l in T.safety_script(st).splitlines() if l != "exit 0"]
    first = lines.index("date; echo 'rig takeover safety net fired'") + 1
    lines[first:first] = ["echo 'rig reboot backstop: the after-reboot check did not finish'", "dmzctl provision off 2>/dev/null || true"]
    if units:
        lines.append("systemctl unmask " + " ".join(sorted(units)) + " 2>/dev/null || true")
    lines += ["systemctl disable --now dmzd.service 2>/dev/null || true"] + disarm_lines() + ["exit 0"]
    return "\n".join(lines) + "\n"


def parse_results(text):
    """[(id, PASS|FAIL)] of the TEST lines in a results file."""
    out = []
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] == "TEST" and f[2] in ("PASS", "FAIL"):
            out.append((f[1], f[2]))
    return out


def finished(text):
    """The boot-time check wrote its last line (or found nothing armed)."""
    return any(tid in ("R1.end.reachable", "R1.armed") for tid, _ in parse_results(text))


def rec(tid, res, detail=""):
    T.rec(tid, res, detail)


def ok(tid, cond, good, bad):
    return T.ok(tid, cond, good, bad)


def link_exists(name):
    return os.path.exists(f"/sys/class/net/{name}")


def takeover_status():
    try:
        with open("/var/lib/dmz/takeover-status.json") as fh:
            return json.load(fh).get("state", "")
    except (OSError, ValueError):
        return ""


def wait_state(want, timeout=600):
    """The detached run ends in confirmed, rolled-back or failed; poll the status file."""
    end = time.time() + timeout
    st = ""
    while time.time() < end:
        st = takeover_status()
        if st in want:
            return st
        time.sleep(5)
    return st


def takeover(*extra, timeout=900):
    c = ["dmzctl", "takeover", "--lan", MGMT_IF, "--address", MGMT_ADDR, "--replace", *extra]
    rc, out = T.sh(c, timeout)
    return rc, out, T.cmd_detail(c, rc, out)


def suppressed_units():
    """The units a takeover suppressed (its manifest); a confirm masks them persistently, which the shared restore does not undo."""
    try:
        with open(T.MANIFEST) as fh:
            items = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(items, dict):
        items = items.get("items") or items.get("suppressed") or []
    if not isinstance(items, list):  # an empty manifest is `null` (run 757)
        return []
    return [i.get("unit") or i.get("Unit") for i in items if isinstance(i, dict) and (i.get("unit") or i.get("Unit")) and not (i.get("process") or i.get("Process"))]


def provision_off_and_rollback(st):
    """Back to the recorded state: provisioning off, the rollback script (rename-back, network manager, addresses), dmzd off, the takeover files, and the
    persistent masks of a confirmed takeover undone (run 744 left hosta-2 with systemd-resolved's sockets masked: no DNS, the runner never came back)."""
    T.sh("dmzctl provision off", 120)
    units = suppressed_units()
    T.restore_state(st)
    if units:
        T.sh(["systemctl", "unmask", *units], 60)
    socks = st.get("resolved_sockets") or {}
    T.sh(["systemctl", "unmask", "systemd-resolved.service", *sorted(socks)], 60)
    if st.get("resolved_active") == "active":
        T.sh(["systemctl", "start", *sorted(u for u in socks if socks[u].get("active") == "active")], 60)
        T.sh("systemctl restart systemd-resolved", 60)
    T.sh("systemctl disable --now dmzd.service", 30)
    for f in (PSTATE, "/etc/dmz/journal.on"):
        try:
            os.remove(f)
        except OSError:
            pass


def scenario_fail(st, orig, target):
    """P2: a failed check rolls back by itself and the NICs are named as before."""
    T.sh("systemctl mask --runtime --now sshd.service sshd.socket", 30)
    try:
        rc, out, d = takeover(timeout=900)
        state = wait_state(("rolled-back", "failed", "confirmed"))
        ok("P2.rolled-back", state == "rolled-back", "the failed sshd check rolled the takeover back by itself", f"state={state!r} {d}")
        ok("P2.named-check", '"sshd"' in out or "sshd" in out, "the output names the failed check", d)
        ok("P2.names", link_exists(T.WAN) and link_exists(T.LAN) and not link_exists("wan0"), f"{T.WAN} and {T.LAN} have their names back",
           f"links: {sorted(os.listdir('/sys/class/net'))}")
        good, nd = T.node_ok(orig, target)
        ok("P2.reachable", good, f"{T.WAN} kept its address and default route; the CI server answers", nd)
    finally:
        T.sh("systemctl unmask --runtime sshd.service sshd.socket", 30)
        if st.get("sshd_active") == "active":
            T.sh("systemctl start sshd.service", 30)


def scenario_ok(st, orig, target):
    """P1: the takeover confirms itself, dmzd and provisioning run, an apply keeps the opening, provision off cleans up."""
    rc, out, d = takeover(timeout=900)
    state = wait_state(("confirmed", "rolled-back", "failed"))
    if not ok("P1.confirmed", state == "confirmed", "the takeover verified the box and confirmed itself", f"state={state!r} {d}"):
        return
    ok("P1.names", link_exists("wan0") and link_exists("lan0"), "the NICs are wan0 and lan0", f"links: {sorted(os.listdir('/sys/class/net'))}")
    ok("P1.dmzd", T.active("dmzd.service") == "active", "dmzd.service runs from the first confirm (R-CLI-72)", T.active("dmzd.service"))
    good, rd = T.reach(target)
    ok("P1.reach", good, "the CI server answers through wan0", rd)
    for _ in range(30):     # the status turns confirmed before the unit starts provisioning (AfterAutoConfirm runs after the confirm)
        if os.path.exists(PSTATE) and T.active("dmz-takeover-run.service") != "active":
            break
        time.sleep(3)
    _, js = T.sh("dmzctl provision status --json", 30)
    try:
        ps = json.loads(js)
    except ValueError:
        ps = {}
    if not ok("P1.provision", bool(ps.get("on")) and MGMT_IP + ":8444" in json.dumps(ps), "provisioning is on with the webbs URL on the management address", js[-300:]):
        # the takeover unit's own words say why provisioning did not start (startProvisioning prints them; the node's journal is not in Loki)
        _, jl = T.sh("journalctl -b -u dmz-takeover-run.service --no-pager -o cat | grep -iE -A3 'provision|webbs|installer|token|fail|error' | tail -40", 30)
        rec("P1.provision.why", "PASS", "the takeover unit's output about provisioning: " + jl.replace("\n", " | ")[-1500:])
        _, dj = T.sh("dmzctl journal show 2>&1 | tail -40", 60)
        rec("P1.provision.journal", "PASS", "dmzctl's journal after the takeover: " + dj.replace("\n", " | ")[-2500:])
        _, ps2 = T.sh("ls -la /var/lib/dmz/ /run/dmz/ 2>&1 | grep -i provision; systemctl status dmz-provision-expiry.timer dmz-webbs.service 2>&1 | head -12", 30)
        rec("P1.provision.state", "PASS", "provisioning files and units: " + ps2.replace("\n", " | ")[-1200:])
    listen = ""
    for _ in range(10):
        _, listen = T.sh("ss -Hltn 'sport = :8444'", 15)
        if MGMT_IP in listen:
            break
        time.sleep(2)
    ok("P1.webbs", MGMT_IP + ":8444" in listen, "webbs listens on the management address (R-WEB-65)", listen[-200:])
    _, chain = T.sh("nft -a list chain inet dmz input", 15)
    ok("P1.opening", 'comment "dmzd-provision"' in chain and f'"{"lan0"}"' in chain, "one opening of tcp/8444 on lan0", chain[-400:])
    ok("P1.installer", T.sh("id installer", 15)[0] == 0, "the installer account exists while provisioning is on (R-SEC-46)", "")
    _, jr = T.sh("dmzctl journal show", 60)
    ok("P1.journal", "takeover" in jr and "verify" in jr, "the journal holds the takeover and its checks (R-LOG-12)", jr[-300:])
    # an apply that changes the ruleset (ssh on the WAN side as well) must keep the opening, and is confirmed through the daemon
    with open(cfg_file()) as fh:
        cfg = fh.read()
    if "wan_to_local: [icmp]" in cfg:
        with open(cfg_file(), "w") as fh:
            fh.write(cfg.replace("wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]"))
    rc, out = T.sh("dmzctl apply", 300)
    ok("P1.apply", rc == 0, "an apply through the daemon", T.cmd_detail("dmzctl apply", rc, out))
    _, chain = T.sh("nft -a list chain inet dmz input", 15)
    ok("P1.reinsert", 'comment "dmzd-provision"' in chain, "the opening survived the ruleset reload (dmzctl provision reinsert)", chain[-400:])
    rc, out = T.sh("dmzctl confirm", 60)
    ok("P1.confirm", rc == 0, "the apply is confirmed", T.cmd_detail("dmzctl confirm", rc, out))
    scenario_webbs_token()
    rc, out = T.sh("dmzctl provision off", 120)
    _, chain = T.sh("nft -a list chain inet dmz input", 15)
    ok("P1.off", rc == 0 and "dmzd-provision" not in chain and T.sh("id installer", 15)[0] != 0 and not os.path.exists(PSTATE),
       "provision off removed the opening, the installer account and the state", T.cmd_detail("dmzctl provision off", rc, out) + chain[-200:])
    listen = ""
    for _ in range(8):      # R-SEC-48: the listener closes within its 5 s check, the token with its file
        _, listen = T.sh("ss -Hltn 'sport = :8443'", 15)
        if "127.0.0.1:8443" not in listen:
            break
        time.sleep(2)
    ok("P1.RSEC48.off", "127.0.0.1:8443" not in listen and not os.path.exists(PTOKENS) and not os.path.exists(PCRED),
       "provision off closed 127.0.0.1:8443 and removed the webbs token and its credential", listen[-200:])
    scenario_unconfirmed()


PTOKENS = "/var/lib/dmz/provision-tokens.json"
PCRED = "/run/dmz/provision-webbs.token"


def api(path, token, body, method="POST"):
    """One request (POST unless said) to the provisioning listener; (status, decoded body). The certificate is not checked here: the page pins it
    (R-WEB-73 tests)."""
    import ssl
    import urllib.error
    import urllib.request
    req = urllib.request.Request("https://127.0.0.1:8443" + path, data=None if body is None else json.dumps(body).encode(), method=method,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=300) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}
    except OSError as e:
        return 0, {"error": str(e)}


def scenario_webbs_token():
    """P1.RSEC48.*: while provisioning is on, the webbs unit's token (its own file, a credential) works on 127.0.0.1:8443 only, applies and confirms
    with node_writable, and a wrong token is refused (R-SEC-48, R-WEB-73, Q-WEB-11). The token is never printed."""
    listen = ""
    for _ in range(10):
        _, listen = T.sh("ss -Hltn 'sport = :8443'", 15)
        if "127.0.0.1:8443" in listen:
            break
        time.sleep(2)
    ok("P1.RSEC48.listen", "127.0.0.1:8443" in listen, "dmzd serves the provisioning listener on 127.0.0.1:8443", listen[-200:])
    modes = {p: (oct(os.stat(p).st_mode & 0o777) if os.path.exists(p) else "missing") for p in (PTOKENS, PCRED)}
    ok("P1.RSEC48.files", all(m == "0o600" for m in modes.values()), "the token file and the credential are 0600", str(modes))
    _, cred = T.sh("cat /run/systemd/transient/dmz-webbs.service", 15)     # `systemctl show` prints LoadCredential as [unprintable] (run 1331)
    ok("P1.RSEC48.unit", "apply-token:" + PCRED in cred and "--apply-api" in cred, "the webbs unit loads the credential and points at the listener", cred[-300:])
    if not os.path.exists(PCRED):
        return
    with open(PCRED) as fh:
        tok = fh.read().strip()
    code, _ = api("/v1/apply", "not-the-token", {})
    ok("P1.RSEC48.wrong", code == 401, "a wrong token is refused on the provisioning listener", f"status {code}")
    rc, doc = T.sh("dmzctl config", 30)
    code, out = api("/v1/apply", tok, {"document": doc, "node_writable": True})
    pid = (out.get("pending") or {}).get("id", "")
    ok("P1.RSEC48.apply", code == 200 and bool(pid), "the webbs token applies the box's own document through the listener",
       f"status {code} {str(out.get('error', ''))[:300]}")
    if pid:
        code, out = api("/v1/confirm", tok, {"id": pid})
        ok("P1.RSEC48.confirm", code == 200, "and confirms it (node.yml writable: the request is root on the box)", f"status {code} {str(out)[:300]}")
    scenario_webbs_secret(tok)


def scenario_webbs_secret(tok):
    """P1.QSEC8.*: the webbs token writes one secret the configuration names and that is not set, through the provisioning listener (Q-SEC-8 A); the
    file is removed again after, so the rig's state is as before. The value is random and never printed. Nothing not set: an information record."""
    import secrets as pysecrets
    code, out = api("/v1/secrets", tok, None, method="GET")
    unset = [s for s in (out.get("secrets") or []) if not s.get("set")]
    if code != 200 or not unset:
        rec("P1.QSEC8.none", "PASS", "no secret to try: the presence check answered %d with %d not set" % (code, len(unset)))
        return
    key, path = unset[0].get("key", ""), unset[0].get("path", "")
    code, out = api("/v1/secrets/" + key, tok, {"value": pysecrets.token_hex(16), "force": False}, method="PUT")
    try:
        ok("P1.QSEC8.write", code == 200 and out.get("set") is True, "the webbs token sets %s on the provisioning listener" % key, f"status {code} {str(out)[:200]}")
        _, mode = T.sh(f"stat -c %a {path}", 10)
        ok("P1.QSEC8.mode", mode.strip() == "600", "and the file is 0600", mode.strip())
    finally:
        T.sh(f"rm -f {path}", 10)


def scenario_unconfirmed(window_min=1, margin_s=180):
    """P1.RCLI63.*: an edit applied and not confirmed goes back by itself, and the box says so (R-CLI-63, R-APPLY-53). Runs on the confirmed takeover
    of P1, after `provision off`, through dmzd (an apply with a rollback window needs the daemon)."""
    _, chain = T.sh("nft list chain inet dmz input", 15)
    with open(cfg_file()) as fh:
        cfg = fh.read()
    new = without_wan_ssh(cfg)
    if not ok("P1.RCLI63.pre", WAN_SSH in chain and new is not None and T.active("dmzd.service") == "active",
              "confirmed: ssh is open on the WAN and dmzd runs; the edit takes ssh off",
              f"wan ssh live={WAN_SSH in chain} edit={'ok' if new else 'gateway.yml has no wan_to_local: [icmp, ssh]'} dmzd={T.active('dmzd.service')}"):
        return
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(cfg_file(), "w") as fh:
        fh.write(new)
    try:
        c = f"dmzctl apply --window {window_min}"
        rc, out = T.sh(c, 300)
        at = announced(out)
        ok("P1.RCLI63.announced", rc == 0 and bool(at), f"the apply says it rolls back at {at} unless confirmed", T.cmd_detail(c, rc, out))
        _, chain = T.sh("nft list chain inet dmz input", 15)
        ok("P1.RCLI63.live", WAN_SSH not in chain, "the edit reached the running box: no ssh on the WAN", chain[-300:])
        t0, back = time.time(), False
        while time.time() < t0 + window_min * 60 + margin_s:     # no confirm: the window runs out
            _, chain = T.sh("nft list chain inet dmz input", 15)
            if WAN_SSH in chain:
                back = True
                break
            time.sleep(5)
        with open(cfg_file()) as fh:
            file_now = "still edited" if without_wan_ssh(fh.read()) is None else "restored"
        ok("P1.RCLI63.reverted", back, f"not confirmed: ssh is open on the WAN again after {time.time() - t0:.0f}s (gateway.yml {file_now})",
           f"still no ssh on the WAN {window_min * 60 + margin_s}s after the apply (gateway.yml {file_now}): {chain[-300:]}")
        _, jr = T.sh(["journalctl", "-u", "dmzd.service", "--since", since, "--no-pager", "-o", "cat"], 30)
        _, st = T.sh("dmzctl status", 60)
        ok("P1.RCLI63.said", ROLLBACK_SAID in jr, f"dmzd's journal says `{ROLLBACK_SAID}`", f"journal: {jr[-400:]!r} status: {st[-200:]!r}")
    finally:
        with open(cfg_file(), "w") as fh:                 # the confirmed text back, whatever the rollback did to the file
            fh.write(cfg)


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def snapshot_dev(dev):
    _, a = T.sh(f"ip -j -4 addr show dev {dev}", 15)
    _, r = T.sh("ip -j route show default", 15)
    try:
        return T.net_snapshot(a, r)
    except (ValueError, KeyError):
        return {"addrs": [], "default": []}


def disarm_reboot():
    for c in disarm_lines():
        T.sh(c, 60)


def reboot_arm(st, orig, target):
    """P3: a fresh takeover that confirms itself is kept, provisioning off, the boot-time check and the backstop armed, the reboot scheduled.
    True when the reboot is scheduled; on False the caller restores the node."""
    for f in (REBOOT_RESULTS, REBOOT_PRE):
        try:
            os.remove(f)
        except OSError:
            pass
    rc, out, d = takeover(timeout=900)
    state = wait_state(("confirmed", "rolled-back", "failed"))
    if not ok("P3.confirmed", state == "confirmed", "a fresh takeover confirmed itself; it is kept for the reboot", f"state={state!r} {d}"):
        return False
    for _ in range(30):     # provisioning starts after the confirm (as in P1): wait for it, then switch it off
        if os.path.exists(PSTATE) and T.active("dmz-takeover-run.service") != "active":
            break
        time.sleep(3)
    T.sh("dmzctl provision off", 120)
    _, nft = T.sh("nft list table inet dmz", 15)
    pre = {"boot_id": boot_id(), "comments": rule_comments(nft), "st": st, "orig": orig, "target": list(target), "units": suppressed_units()}
    if not ok("P3.recorded", bool(pre["boot_id"]) and bool(pre["comments"]) and link_exists("wan0") and T.active("dmzd.service") == "active",
              f"before the reboot: {len(pre['comments'])} rules, wan0 and lan0, dmzd active", f"pre={json.dumps(pre)[:400]} dmzd={T.active('dmzd.service')}"):
        return False
    os.makedirs(REBOOT_DIR, exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    for f in SCRIPTS:
        with open(os.path.join(here, f)) as src, open(os.path.join(REBOOT_DIR, f), "w") as dst:
            dst.write(src.read())
    with open(REBOOT_PRE, "w") as fh:
        json.dump(pre, fh, indent=1)
    with open(BACKSTOP_SCRIPT, "w") as fh:
        fh.write(backstop_script(st, pre["units"]))
    os.chmod(BACKSTOP_SCRIPT, 0o755)
    for path, text in reboot_units().items():
        with open(path, "w") as fh:
            fh.write(text)
    T.sh("systemctl daemon-reload", 60)
    rc, out = T.sh(f"systemctl enable {CHECK_UNIT}.service {BACKSTOP_UNIT}.timer", 60)
    if not ok("P3.armed", rc == 0, f"the boot-time check and the {BACKSTOP_MIN} min backstop are enabled", T.cmd_detail("systemctl enable", rc, out)):
        disarm_reboot()
        return False
    # the transient safety net (35 min) stays armed: it restores the node if the reboot does not happen; a reboot clears it
    rc, out = T.sh(["systemd-run", f"--on-active={REBOOT_DELAY_S}s", f"--unit={REBOOT_UNIT}", "systemctl", "reboot"], 20)
    if not ok("P3.reboot", rc == 0, f"the node reboots in {REBOOT_DELAY_S}s; rig-1b-reboot-check.yml reports R1.* once its runner is back",
              T.cmd_detail("systemd-run reboot", rc, out)):
        disarm_reboot()
        return False
    return True


def after_reboot():
    """R1.*, run once by rig-reboot-check.service at the boot after P3; then the node is restored and the units removed."""
    T.RESULTS_FILE = REBOOT_RESULTS
    try:
        with open(REBOOT_PRE) as fh:
            pre = json.load(fh)
    except (OSError, ValueError) as e:
        rec("R1.armed", "FAIL", f"no record of an armed reboot ({e}): nothing checked")
        disarm_reboot()
        return
    st, orig, target = pre["st"], pre["orig"], tuple(pre["target"])
    try:
        b = boot_id()
        ok("R1.rebooted", bool(b) and b != pre["boot_id"], f"a new boot ({b[:8]})", f"the boot id did not change ({b})")
        good, rd = False, ""
        for _ in range(36):                      # the network and the CI server, up to 3 min after the unit starts
            good, rd = T.reach(target)
            if good:
                break
            time.sleep(5)
        now = snapshot_dev("wan0")
        ok("R1.reachable", good and wan_kept(orig, now), f"wan0 (ens18 before the takeover) has {now['addrs']} and default {now['default']}; the CI server answers",
           f"now={now} orig={orig} {rd}")
        ok("R1.names", link_exists("wan0") and link_exists("lan0") and not link_exists(T.WAN) and not link_exists(T.LAN),
           "the NICs are wan0 and lan0 after the boot", f"links: {sorted(os.listdir('/sys/class/net'))}")
        ok("R1.dmzd", T.active("dmzd.service") == "active", "dmzd.service runs after the boot", T.active("dmzd.service"))
        rc, nft = T.sh("nft list table inet dmz", 15)
        cm = rule_comments(nft)
        ok("R1.ruleset", rc == 0 and cm == pre["comments"], f"the confirmed ruleset is loaded: the same {len(cm)} rules as before the reboot",
           f"rc={rc} missing={sorted(set(pre['comments']) - set(cm))} extra={sorted(set(cm) - set(pre['comments']))}")
        status, timer = takeover_status(), T.active(T.TIMER + ".timer")
        _, j = T.sh(["journalctl", "-b", "-u", "dmzd.service", "--no-pager", "-o", "cat"], 30)
        rolled = "rolling back" in j
        ok("R1.confirmed", status == "confirmed" and timer != "active" and not rolled,
           "still confirmed: no rollback timer, and dmzd rolled nothing back at boot", f"status={status!r} timer={timer} dmzd rolling back={rolled}")
    except Exception as e:  # noqa: BLE001: the restore runs whatever happened
        rec("R1.exception", "FAIL", repr(e))
    finally:
        provision_off_and_rollback(st)
        T.cleanup(st, True)
        disarm_reboot()
        good, d = T.node_ok(orig, target)
        if not ok("R1.end.reachable", good, f"restored after R1: {T.WAN} by its old name, its address and default route; the CI server answers", d):
            T.sh(f"sh {T.SAFETY}", 300)


def reboot_report(timeout=1800):
    """rig-1b-reboot-check.yml: wait for the boot-time check to finish, print its TEST lines; a FAIL or no result fails the job."""
    end = time.time() + timeout
    text = ""
    while True:
        try:
            with open(REBOOT_RESULTS) as fh:
                text = fh.read()
        except OSError:
            text = ""
        if finished(text):
            break
        if time.time() > end:
            rec("R1.report", "FAIL", f"no finished result in {REBOOT_RESULTS} after {timeout}s (the backstop restores the node {BACKSTOP_MIN} min after the boot)")
            return
        time.sleep(10)
    for line in text.splitlines():
        if line.startswith("TEST "):
            print(line[:700], flush=True)
    T.results.extend(parse_results(text))


def run():
    if not os.path.exists("/usr/bin/dmzctl"):
        rec("P0.setup", "FAIL", "dmzctl is not installed: run migrate_flow.py install and takeover_flow.py build first")
        return
    os.makedirs(T.WORK, exist_ok=True)
    st = T.record_state(lambda c: T.sh(c, 15))
    st["sshd_active"] = T.active("sshd.service")
    orig = T.snapshot()
    target = T.ci_target()
    if not T.arm_safety(st):
        return
    clean = True
    armed = False
    try:
        for name, fn in (("P2", scenario_fail), ("P1", scenario_ok)):
            try:
                fn(st, orig, target)
            except Exception as e:  # noqa: BLE001: whatever happens, the restore runs
                clean = False
                rec(f"{name}.exception", "FAIL", repr(e))
            provision_off_and_rollback(st)
            good, d = T.node_ok(orig, target)
            rc, out = T.sh(f"getent hosts {target[1]}", 20)     # node_ok pins the IP with --resolve: DNS itself is checked here
            ok(f"{name}.end.dns", rc == 0, f"{target[1]} resolves through the node's own resolver again", f"getent rc={rc} {out[-120:]}")
            good = good and rc == 0
            ok(f"{name}.end.reachable", good, f"after {name}: {T.WAN} by its old name, its address and default route; the CI server answers", d)
            if not good:
                clean = False
                T.sh(f"sh {T.SAFETY}", 300)
                break
        if clean and os.environ.get("RIG_REBOOT", "no") == "yes":
            if any(r == "FAIL" for _, r in T.results):
                print("note: P3 (the reboot) not run: a check before it failed", flush=True)
            else:
                try:
                    armed = reboot_arm(st, orig, target)
                except Exception as e:  # noqa: BLE001
                    rec("P3.exception", "FAIL", repr(e))
                if not armed:
                    provision_off_and_rollback(st)
                    disarm_reboot()
    finally:
        if not armed:               # armed: the boot-time check restores the node (and the packaged binaries) after R1
            T.cleanup(st, clean)
    T.repeat_results()


def main(argv):
    modes = {"run": run, "after-reboot": after_reboot, "reboot-report": reboot_report}
    if len(argv) < 2 or argv[1] not in modes:
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        print("provision_flow: must run as root", file=sys.stderr)
        return 2
    modes[argv[1]]()
    return 1 if any(r == "FAIL" for _, r in T.results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
