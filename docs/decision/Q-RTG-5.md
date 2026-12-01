---
id: Q-RTG-5
title: "Who owns /etc/bird/dmz-role.conf under HA: the apply (the configured role, today's spec) or the gate (the VRRP state)?"
status: decided
raised: 2026-11-27
decided: 2026-11-30
decider: owner
blocks: [R-RTG-8 rig proof]
spec: [docs/spec/routing.md (R-RTG-8)]
related: [Q-RTG-1]
superseded_by:
---

# Q-RTG-5: Who owns the BGP role file under HA?

Decision: A: the gate (VRRP state) owns the content of /etc/bird/dmz-role.conf; the apply only creates it when missing and removes it.

## Question

R-RTG-8 has two writers for `/etc/bird/dmz-role.conf`:
- **The apply** writes the **configured** role on every apply (primary `false`, secondary `true`, notify `reload bird`).
- **The HA gate** rewrites it from the **VRRP state**. keepalived's notify runs the gate on every state change, and bird's reload runs it too.

When the node's state is not its configured role, the two disagree. That happens on a promoted standby after a failover, and on the primary right after its first apply, before it wins the election.
Each apply then writes the file back to the configured role, and the reload's gate writes it back to the state. The apply reports a change every time
(not idempotent, R-APPLY's "a second apply changes nothing").

## Context

- **Before report-71 (2.0.19):** the reload's gate could not write the file (bird.service keeps /etc read-only). The apply's value won until the next VRRP change, so a promoted standby announced itself as standby (prepend) after any apply. The apply looked idempotent, but routing was wrong.
- **With 2.0.19:** routing is right after an apply. Rig run 929 (rig-1, H) then showed:
  - H1.role-file: DMZ_STANDBY=True on hosta at apply time, while it was still BACKUP.
  - H.idempotent: the second apply changed 2 files.

  Both follow from the two writers.

- **Field, 2026-11-30 (dmzd 2.0.42, the field HA pair's node dmzd-0, owner's paste):** `apply --check` planned `DMZ_STANDBY = true` to `false` in
  `/etc/bird/dmz-role.conf` with a `reload bird` handler; the apply installed it and the confirm went through; `dmzctl converged` then said `not converged:
  file /etc/bird/dmz-role.conf differs from the rendered one` and `handler pending: reload bird`. The node's VRRP state was BACKUP while its configured
  role is primary, so the gate had written `true`, the apply wrote `false`, and the reload's gate wrote `true` again. Consequences: **(1)** `converged` (R-API-9)
  and so every script that waits on it stays red on any node whose state differs from its role, and the next apply plans the same two lines; **(2)** between the
  apply's write and the gate's rewrite a standby announces itself as the active node (no prepend) to its BGP peers, for the length of one bird reload.

## Options

- **A. The gate owns the content; the apply only seeds it.** The apply writes the file only when it is missing (a create-only plan file, a new plan option), always owns its removal, and never rewrites it.
  - Idempotent, and routing follows the state.
  - A plan/apply feature and a plan.json field: golden rows for the HA BGP examples.
- **B. The apply writes the role from the current VRRP state when the node has one** (`/run/dmz/ha.state`), and the configured role only before the first state.
  - The two writers agree.
  - Rendering then depends on runtime state, which dmzd's model avoids: renders come from gateway.yml alone.
- **C. Keep the spec; the idempotency checks ignore this one file.**
  - Simple, but "changed=1" on every apply of a promoted standby stays, and admins see churn.

## Recommendation

A. The role is runtime state, and the gate is the only writer that knows it. The apply's job is to make sure the file exists before BIRD reads the include.

## Decision

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content"

For this record: "q-rtg-5: gate owns the content". Option A: the HA gate (the VRRP state) is the only writer of the file's content; the apply writes it only when it is missing (a create-only plan file), always owns its removal, and never rewrites it. A second apply changes nothing, and routing follows the state.
Option A (owner, 2026-11-30: "gate owns the content"). The gate is the only writer of the file's content; the apply creates it when it is missing (a create-only plan file, `plan.CreateOnly`, `"create_only": true` in plan.json) and always owns its removal.

## Actions

- [x] R-RTG-8 text; the plan option (create-only) with its test (TestApply_RRTG8_GateOwnsTheRoleFile, TestApply_RRTG8_RoleFileRemovedWithHA, TestRouting_RRTG8_RendersTheStandbyPreference); the goldens per the golden rules: no golden example renders HA together with BGP, so no golden file changed.
- [ ] Rig H: H1.role-file judges the file against the VRRP state; H.idempotent passes on a node whose state differs from its role.
