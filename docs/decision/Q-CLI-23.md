---
id: Q-CLI-23
title: "Restarting a failed or half-finished takeover, bootstrap or pairing on a field unit"
status: decided
raised: 2026-12-08
decided: 2026-12-09
decider: owner
blocks: []
spec: [cli.md, ha.md]
related: [Q-CLI-22, Q-CLI-12, Q-CLI-13]
superseded_by:
kind:
---

# Q-CLI-23: Restarting a failed or half-finished takeover, bootstrap or pairing on a field unit

Decision: Option B: a read-only diagnosis of every leftover, and a restart that clears only the takeover's own state; secrets, pins, seal and configs stay manual.

## Question

Owner, 2026-12-08: "I think that in the field units should be able to (re)start broken/failed takeovers.  We're still blocked by failed takeovers or half-configured sessions, or old standalone configurations."

What may dmzctl do for an admin whose unit stopped halfway, and which leftover state may it clear? Today each command refuses on what it finds (a failed takeover status, an old `gateway.yml` next to `node.yml`, a stale `pairing.json`, a missing secret, a seal, a pair that is not converged) and nothing lists them together or says which one to clear first.

## Context

Field evidence (2026-12-08, two units on 2.1.60). `dmzctl ha pair` on the secondary: `/etc/dmz/dmzd.yml is invalid: ha.vip.lan: required`. `dmzctl ha peer setup joshua@10.77.0.9` on the primary got as far as the secondary's facts and stopped with `dmzd-0 is in FAULT: fix the pair first (dmzctl ha status)` (`internal/ctl/hapeer/link.go`: the setup needs one node MASTER and the other BACKUP, both converged and pinned). That is the last step of the journey, reached before the steps it depends on were done, and the refusal does not say why the node is in FAULT.

`ha peer recover` (R-HA-54, R-HA-55) is the model: read-only, one line per item, a fixed console plan, nothing changed.

Same day, secondary: `host status` confirmed, `bootstrap --dry-run` printed the plan and refused at `secrets` with the exact fix (`bootstrap` on the primary, then `bootstrap --join TOKEN` here), `/etc/dmz/ha` empty, no `/var/lib/dmz/bootstrap`, seal off. Nothing needed restarting: the unit had never joined. So `bootstrap --dry-run` already is most of option A for the bootstrap steps; what is missing is the same plan for the pair state (FAULT and why), the old single-file and `.bak` configs, and the takeover leftovers.

Same unit, later: `ip -br link` shows wan0 and lan0 renamed and UP, the HA NIC still `ens20`, DOWN. The takeover (confirmed 2026-12-07) knew only wan and lan; the HA NIC entered node.yml on 2026-12-08 and no apply has run since (applied.json 2026-12-07 14:00). The apply refuses on the missing HA secret and sync key, the secrets come from `bootstrap --join`, and the pair needs the HA link: the circle of Q-CLI-22. Way out by hand: join over the LAN or WAN address (`--primary`), then `apply -e dmz_rename_links=true` from the console. Product gap: a NIC added after the takeover has no safe one-step way to be renamed and brought up; see the open rename point in Q-CLI-22 and whether the secrets check may be skipped for a rename-only apply.

## Options

- A: a read-only `dmzctl host diagnose` (or `bootstrap --status`): every leftover with its evidence and the one console step that clears it, in the order to do them. Nothing is changed. Matches Q-CLI-22 ("a clear plan and idempotence").
- B: A, and `bootstrap --restart` / `host takeover --restart`, which clear a failed takeover's own state (status file, `takeover-before/`, snapshot) and run the step again. Never touches secrets, pins, the seal, or configs; those stay console steps. Needs the host name typed, like `ha seal off`.
- C: B, and a `--force` that also backs up and replaces old standalone configs on this box, the way `ha add --force` does on the second box (R-CLI-112).

## Recommendation

A now, B after one field round, C only if the units still need it. A is testable without a box; B changes a live firewall's state and needs the KVM bed (CLAUDE.md, local KVM bed first). Also: the refusals of `ha peer setup` should say why (FAULT: which check failed) and which earlier step is missing.

## Decision

Owner (2026-12-09), verbatim: "I think that option B is correct."

Before that, decided in part on 2026-12-08 (the secrets circle of report-115). Owner: "The bootstrpa cycle has too mane dead ends.  We need to fix the cycle." and "Single failures create an inescapable cascade which ends up requiring intense manual labor that i want to avoid." Made then: a missing HA secret or sync key holds the HA component and the rest of the apply runs (R-APPLY-10).

What it means:

- **A, the diagnosis.** A read-only command lists every leftover: the takeover state and its timer, a pending or corrupt apply, the token, `joined.json`, a pin that differs from the key the peer advertises, the seal, and old single-file or `.bak` configs. For each it gives the evidence and the one console step that clears it, in the order to run them, and it changes nothing. If Q-CLI-24 is decided, this is its `dmzctl state` view; otherwise it is a command of its own.
- **B, the restart.** `host takeover --restart` (also reachable as `bootstrap --restart`) clears only the takeover's own state and runs the takeover again with a fresh dead-man timer: `takeover-status.json`, `takeover-before/`, `takeover-snapshot.json`, the suppressed-unit manifests, and a leftover `inet dmz-adopt` table. The admin types the host name to confirm, as for `ha seal off`. It never touches secrets, pins, the seal or configuration files: those stay console steps that the diagnosis names. The first case is a node that rebooted inside its takeover window (the dead-man timer is transient and is gone; design note `docs/dev/design/layered-state.md`, defect 2).
- **C is not chosen.** Old standalone configs on this box are reported by the diagnosis and moved by hand; `ha add --force` keeps covering the second box (R-CLI-112).

## Actions

- [x] A missing pair secret holds HA instead of stopping the apply (R-APPLY-10, `TestSecret_RAPPLY10_MissingHoldsHAOnly`, 2.1.64).
- [x] Field evidence: report-115, report-116 and the diag archives of 2026-12-09.
- [ ] Spec: the diagnosis (with Q-CLI-24's state model if decided) and `host takeover --restart`, as `planned` requirements in cli.md.
- [ ] Build B with a KVM bed scenario: a node rebooted inside its takeover window is restarted and confirmed.
