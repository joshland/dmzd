---
id: Q-WEB-3
title: "The takeover renumbers the machine: how should webbs and dmzctl handle the certain loss of a network connection?"
status: decided
raised: 2026-11-18
decided: 2026-11-21
decider: owner
blocks: [R-WEB-33]
spec: [webbs.md, BOOTSTRAP.md]
related: [Q-WEB-2, Q-CLI-12, Q-WEB-9, Q-CLI-15]
superseded_by:
---

# Q-WEB-3: The takeover renumbers the machine: how should webbs and dmzctl handle the certain loss of a network connection?

## Question

Owner (2026-11-18, field test, report-21): the machine is being **renumbered** by the takeover (its addresses change), so a network connection is certain to be lost, and the owner wants "a more organized approach". What should the tool do when the admin is connected over the network and the address is going to change?

## Context

What exists today (read from `internal/ctl/host/host.go`, `internal/ctl/bootstrap/bootstrap.go`, `internal/webbs/takeover.go`, [BOOTSTRAP.md](../install/BOOTSTRAP.md)):

- `dmzctl host takeover` arms a dead-man timer first (`systemd-run --unit=dmz-takeover-rollback --on-active=<window>m`, window 1 to 60 minutes, default 10), then disables NetworkManager, starts systemd-networkd and applies the config. If a step fails, or `dmzctl host confirm` does not come in time, `/usr/lib/dmz/takeover-rollback.sh` returns the box to NetworkManager. Refuses a second takeover while one waits.
- `dmzctl bootstrap` shows its plan and asks `Apply this plan? [y/N]`; it runs in the foreground of the caller's terminal. Nothing detaches it: if an ssh session dies, SIGHUP may stop the run half-way (the timer is a systemd unit and survives, so the rollback still comes; the state of steps after the takeover, such as `pairing` and `linkpair`, is left for a re-run, which the design allows).
- The ssh client address (`SSH_CONNECTION`) is read in `discover` only so that `host adopt` can note the admin's own address in the draft. Nothing detects "this session will lose its address" and nothing warns about it in dmzctl.
- No log of the run is kept for reading later (output goes to the terminal only); the files under `/var/lib/dmz/bootstrap` hold step state, not a report.
- No staging: the takeover is one apply; old and new addresses never coexist, unless the config itself keeps the old one.
- webbs says (R-WEB-33) that a connection may be lost and the old setup returns on a failure; it does not say, until 1.40.40, how to confirm from the console. 1.40.40 adds two lines naming `sudo dmzctl host confirm` from the console.

## Options

1. **Detached run with a report.** `dmzctl bootstrap` (from webbs, or by flag) runs under `systemd-run` (or `setsid`) as a transient unit, logging to a file (`/var/log/dmz/bootstrap-<time>.log` or `/run/dmz/`), after the plan is shown and answered in the terminal. A dropped connection no longer kills it. The result (done / failed / rolled back, the new addresses, the confirm deadline) is written to a small status file that `dmzctl bootstrap --status` and the console print after the admin reconnects on the **new** address. Needs: a detach mode and a log path in `bootstrap`, a status file and `--status`, a test that a SIGHUP does not stop the run; webbs would call it instead of the foreground command. Cost: moderate; the plan question stays in the terminal; output is no longer live unless followed (`journalctl -fu`). It does not make the loss of the connection go away; it makes it harmless and the outcome visible.
2. **Refuse over a remote session when the address changes.** Before the takeover, compare the addresses the config will give the interfaces with the current ones (the data `host adopt` already reads) and look at `SSH_CONNECTION` / `SSH_TTY`. If the session's local address will go away, refuse, and print the exact commands for the physical or hypervisor console (`sudo dmzctl bootstrap`, then `sudo dmzctl host confirm`), with `--allow-remote` as the explicit override. Needs: an address-diff function (the pieces exist in `host`), the session check, a flag, a test with a fake environment. Cost: small; the safest for an unattended box; but the common first run of a rented or remote machine has no console, so the override gets used and the problem remains there.
3. **Staged renumber.** Add the new address as a secondary address on the old interface first; take over; from the admin's side, verify reachability on the new address (a `confirm` that only works when issued from a session that arrived on the new address, or an explicit `dmzctl host verify`); only then remove the old address. The dead-man timer covers the whole sequence, so no confirm means the old state returns. Needs: a two-phase apply in `host takeover` (a "bridge" address list), a verify step bound to the source address of the confirming session, rollback of the extra address, spec and tests in R-APPLY or a new R-HOST id, and a rig scenario. Cost: highest (new apply behaviour, new rig test); it is the only option that lets a remote admin move over without a console and without relying on luck.

## Recommendation

Option 1 now, then option 2 as its guard, option 3 later if remote renumbering without a console proves common.

Reason: the loss of the connection is certain, so the tool should make it harmless first (the run survives, the result is written down, the dead-man timer already protects the box) and make it visible after reconnecting on the new address. Option 2 is a cheap refusal that sits in front of it and tells the admin the one thing they need ("use the console"); together they are an organized approach for one small build. Option 3 is the right end state for remote machines but is a new apply behaviour that should follow a rig scenario, not come first.

## Decision

Owner (2026-11-21). First answer, to "Run the takeover over an ssh session?": "Warn and proceed". Then the owner revised it: "I think that we either accept the takeover (option 1), or try a pivot with a secondary address and test it." Confirmed, to "Which did you mean for the takeover, and in what order?": "Detached run now, staged pivot later (Recommended)".

**Option 1 now, option 3 later.** The takeover runs detached (a transient unit with a log and a status file read after reconnecting on the new address); the staged pivot (secondary address, verify from the new address, then remove the old) follows once proven on a rig. The takeover is not refused over ssh; it warns that the connection will be lost. Immediate rollback, restore points and the emergency listener that gives a way back in are in [Q-CLI-15](Q-CLI-15.md); the rollback of the addresses is also in [Q-WEB-9](Q-WEB-9.md).

## Actions

- [x] Owner answered, then revised: detached run now, staged pivot later (2026-11-21).
- [ ] Spec: the warning text and the proceed rule as an R-WEB / R-CLI requirement; BOOTSTRAP.md.
