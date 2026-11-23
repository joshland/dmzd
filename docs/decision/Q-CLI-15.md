---
id: Q-CLI-15
title: "Recovery as a lifecycle feature: restore points, immediate rollback of a takeover or bootstrap, and emergency access"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-WEB-46]
spec: [spec/cli.md, spec/apply.md, spec/api.md, spec/doctor.md, spec/security.md]
related: [Q-WEB-3, Q-WEB-7, Q-WEB-8, Q-WEB-9, Q-API-1, Q-SEC-4]
superseded_by:
---

# Q-CLI-15: Recovery as a lifecycle feature

## Question

Terraform handles its own recovery; every other path needs one. A failed bootstrap needs an immediate rollback command (the admin will not wait for the dead-man timer), and admins need a simple way to build an out-of-band path into a firewall that has lost its network.

## Context

- `host takeover` and `apply` arm a dead-man timer and snapshot the pre-apply state (R-CLI-52, R-APPLY-52, R-APPLY-53). The only manual undo of a takeover is `sh /usr/lib/dmz/takeover-rollback.sh`; no `dmzctl` command rolls back now.
- The apply engine keeps no backup copy of a changed file (apply.md, SR-021); `dmzctl edit` keeps one, the webbs install keeps another (`/var/lib/dmz/backup`); nothing restores from them.
- The API listener refuses a wildcard and a WAN-side address (R-API-3, R-API-8; `api.CheckListenAddr`, `CheckListenNotWAN`).

## Options

As put to the owner on 2026-11-21: Q-WEB-3 order (detached run then staged pivot; pivot only; detached only); restore-point contents (config and state with secrets by reference; everything root-only; config only); emergency on a WAN side (yes with `--from` and expiry; never; yes with console confirmation); Terraform boxes (refuse restore, emergency allowed; refuse all; allow with drift).

## Recommendation

The first option of each.

## Decision

Owner (2026-11-21), verbatim: "backup/restore: we want to introduce recovery to this as a lifecycle feature. Terraform handles it's own, all other paths need a recovery method. We also need a dmzctl method for rolling back for a failed bootstrap. The admin won't want to wait for the timeout." And: "What about a command to add a temporary API listener on an address. dmzctl emergency listen-on --iface ens19 --address x.x.x.x -- we can perhaps put emergency/dr/bootstrap options here. The admins will want to be able to build a path to out-of-band/emergency administration as simply as possible."

Answers (verbatim): "Detached run now, staged pivot later (Recommended)"; "Config and state, secrets by reference (Recommended)"; "Yes, only with --from CIDR and a short expiry (Recommended)"; "Refuse restore; emergency access still works (Recommended)".

1. **Restore points (local-managed boxes).** Automatic points before install, apply, takeover and upgrade, and at every confirm, so a last known good always exists. `dmzctl backup create|list|show|restore|prune` and `dmzctl restore --last-good`. A point holds `gateway.yml`, the dmz state directories and the pre-takeover network files; **secret files are not copied**: a restore says which secrets must be supplied again (`dmzctl secret check`, Q-SEC-4).
2. **Immediate rollback.** `dmzctl host rollback` and `dmzctl bootstrap rollback` cancel the dead-man timer and restore at once, including the live addresses saved before the takeover (Q-WEB-9).
3. **Takeover over ssh (Q-WEB-3, replaces "Warn and proceed").** Option 1 first: the run is detached (a transient unit with a log and a status file read after reconnecting on the new address). Option 3, the staged pivot (secondary address, verify, then remove the old), follows once proven on a rig.
4. **Emergency access.** `dmzctl emergency listen-on --iface IF --address ADDR --from CIDR [--for DURATION]`, with `off` and `status`; root on the console. It adds the address if the interface lacks it, opens one temporary firewall rule for that interface and port, starts the TLS listener and mints a one-time token shown only on the console. It expires by itself and reverts every change. A WAN-side interface or address is allowed **only** with `--from CIDR` (never 0.0.0.0/0), a short expiry with a hard maximum, a doctor critical alert while open and a log line; this is the one exception to R-API-3 and R-API-8. The verb is the home for later emergency, dr and bootstrap options.
5. **Terraform-managed boxes (Q-WEB-7).** Restore refuses and points to Terraform state. `emergency listen-on` and the rollback of a failed takeover stay allowed: they do not rewrite the managed document.

6. **A short console MOTD and help topics (owner, later the same day).** Owner, verbatim: "We should have a MOTD that includes only the most important commmands on direct console login. - how to bootstrap, and how to add an emergency listener. maybe a separate set of viewable docs "dmzctl help dr", "dmzctl help bootstrap", "dmzctl help emergency"".
   - **MOTD.** On a direct console login only, a few plain lines (80 columns, no colour needed) naming the most important commands: how to bootstrap and how to add an emergency listener, with a pointer to `dmzctl help`. It is not a manual. The webbs-mode lines of [Q-WEB-8](Q-WEB-8.md) (the webbs code, and apart from it the pairing code) are added to it while webbs mode is on.
   - **`dmzctl help <topic>`** prints viewable documentation from the binary itself, so it works on a box with no docs: `bootstrap`, `dr` (backup, restore, rollback), `emergency`, and a list when no topic is given. Today only `--help` per command exists (R-CLI-4).
   - A test checks that every command a MOTD line or help topic names exists, so the text cannot drift from the commands.

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Spec: restore points and `dmzctl backup|restore` (cli.md, apply.md), `host rollback` and `bootstrap rollback` (R-CLI-52 amended), `dmzctl emergency` and the R-API-3 / R-API-8 exception (api.md), the doctor alerts (doctor.md, docs/admin/ALERT-CATALOGUE.md).
- [ ] Detail for the spec: the default and maximum emergency expiry, the restore-point retention, when the MOTD is shown after the box is configured (suggested: always the emergency and dr lines, the bootstrap line only while unconfigured), and how it is limited to the console (sshd may print /etc/motd too: check the Arch defaults).
- [ ] Spec: `dmzctl help <topic>` and the MOTD (cli.md, webbs.md), the text-versus-commands test.
