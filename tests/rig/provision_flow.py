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


WAN_SSH = 'comment "wan ssh"'                 # the rendered rule of wan_to_local: ssh
ANNOUNCE_RE = re.compile(r"rolls back at (\d\d:\d\d:\d\d) unless confirmed")
ROLLBACK_SAID = "rolling back: the apply was not confirmed in time"    # dmzd, R-APPLY-53


def without_wan_ssh(cfg):
    """R-CLI-63's edit: ssh taken off the WAN (`wan_to_local: [icmp, ssh]` -> `[icmp]`). None when the config has no such line."""
    new = re.sub(r"^([ \t]*wan_to_local:[ \t]*)\[[ \t]*icmp[ \t]*,[ \t]*ssh[ \t]*\][ \t]*$", r"\g<1>[icmp]", cfg, flags=re.M)
    return new if new != cfg else None


def announced(out):
    """The time the apply says it rolls back at, or "" when it does not say so."""
    m = ANNOUNCE_RE.search(out or "")
    return m.group(1) if m else ""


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
    ok("P1.provision", bool(ps.get("on")) and MGMT_IP + ":8444" in json.dumps(ps), "provisioning is on with the webbs URL on the management address", js[-300:])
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
    with open(T.CFG) as fh:
        cfg = fh.read()
    if "wan_to_local: [icmp]" in cfg:
        with open(T.CFG, "w") as fh:
            fh.write(cfg.replace("wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]"))
    rc, out = T.sh("dmzctl apply", 300)
    ok("P1.apply", rc == 0, "an apply through the daemon", T.cmd_detail("dmzctl apply", rc, out))
    _, chain = T.sh("nft -a list chain inet dmz input", 15)
    ok("P1.reinsert", 'comment "dmzd-provision"' in chain, "the opening survived the ruleset reload (dmzctl provision reinsert)", chain[-400:])
    rc, out = T.sh("dmzctl confirm", 60)
    ok("P1.confirm", rc == 0, "the apply is confirmed", T.cmd_detail("dmzctl confirm", rc, out))
    rc, out = T.sh("dmzctl provision off", 120)
    _, chain = T.sh("nft -a list chain inet dmz input", 15)
    ok("P1.off", rc == 0 and "dmzd-provision" not in chain and T.sh("id installer", 15)[0] != 0 and not os.path.exists(PSTATE),
       "provision off removed the opening, the installer account and the state", T.cmd_detail("dmzctl provision off", rc, out) + chain[-200:])
    scenario_unconfirmed()


def scenario_unconfirmed(window_min=1, margin_s=180):
    """P1.RCLI63.*: an edit applied and not confirmed goes back by itself, and the box says so (R-CLI-63, R-APPLY-53). Runs on the confirmed takeover
    of P1, after `provision off`, through dmzd (an apply with a rollback window needs the daemon)."""
    _, chain = T.sh("nft list chain inet dmz input", 15)
    with open(T.CFG) as fh:
        cfg = fh.read()
    new = without_wan_ssh(cfg)
    if not ok("P1.RCLI63.pre", WAN_SSH in chain and new is not None and T.active("dmzd.service") == "active",
              "confirmed: ssh is open on the WAN and dmzd runs; the edit takes ssh off",
              f"wan ssh live={WAN_SSH in chain} edit={'ok' if new else 'gateway.yml has no wan_to_local: [icmp, ssh]'} dmzd={T.active('dmzd.service')}"):
        return
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(T.CFG, "w") as fh:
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
        with open(T.CFG) as fh:
            file_now = "still edited" if without_wan_ssh(fh.read()) is None else "restored"
        ok("P1.RCLI63.reverted", back, f"not confirmed: ssh is open on the WAN again after {time.time() - t0:.0f}s (gateway.yml {file_now})",
           f"still no ssh on the WAN {window_min * 60 + margin_s}s after the apply (gateway.yml {file_now}): {chain[-300:]}")
        _, jr = T.sh(["journalctl", "-u", "dmzd.service", "--since", since, "--no-pager", "-o", "cat"], 30)
        _, st = T.sh("dmzctl status", 60)
        ok("P1.RCLI63.said", ROLLBACK_SAID in jr, f"dmzd's journal says `{ROLLBACK_SAID}`", f"journal: {jr[-400:]!r} status: {st[-200:]!r}")
    finally:
        with open(T.CFG, "w") as fh:                 # the confirmed text back, whatever the rollback did to the file
            fh.write(cfg)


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
    finally:
        T.cleanup(st, clean)
    T.repeat_results()


def main(argv):
    if len(argv) < 2 or argv[1] != "run":
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        print("provision_flow: must run as root", file=sys.stderr)
        return 2
    run()
    return 1 if any(r == "FAIL" for _, r in T.results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
