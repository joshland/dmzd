---
id: Q-HA-29
title: "Does `dmzctl ha rate-reset` work on a VIP pair (no ha.wan.shared)?"
status: decided
raised: 2026-11-17
decided: 2026-11-17
decider: owner
blocks: [R-HA-30]
spec: [cli.md, ha.md]
related: [Q-HA-16, Q-HA-18]
superseded_by:
---

# Q-HA-29: Does `dmzctl ha rate-reset` work on a VIP pair (no ha.wan.shared)?

## Question

R-HA-30's role-change limiter runs in the guard of a VIP pair as well as of a shared-WAN pair (ha.md, the gap paragraph under S-7), and `dmzctl doctor` check `ha.rolerate` tells the operator to run `dmzctl ha rate-reset`. But `dmzctl ha rate-reset` refuses a node without `ha.wan.shared` (cli.md: "needs `ha.wan.shared`"; internal/ctl/ha/ha.go runRateReset). On a VIP pair the alarm can then only end with the 30 minute cool-down.

Evidence: rig run 497 (rig-1, hosta): keepalived's own restart at the start of block K made 5 role changes in 10 minutes (STOP, FAULT, BACKUP, FAULT, BACKUP, MASTER), the guard raised AL-HA-30 at 09:51:53, and `dmzctl ha rate-reset` could not clear it, so `dmzctl doctor` reported a defect at 09:53.

## Options

- A. `rate-reset` works on every HA node whose guard runs (the guard request is the same). The doctor text stays true. One line in cli.md and one test.
- B. Keep the refusal and make the doctor text say that on a VIP pair the alarm ends with the cool-down.
- C. As A, and a keepalived restart that dmzd itself causes (an apply) does not count as role changes.

## Recommendation

A: the limiter and its alarm are the same on both pair shapes, so the operator's way out should be too. C is worth a look separately: an apply that restarts keepalived should not trip the backstop meant for crashes and flapping.

## Decision

Owner (2026-11-17), verbatim: "q-ha-29: yes"

Taken as the recommended option **A**: `dmzctl ha rate-reset` works on every HA node whose guard runs, a VIP pair included; the doctor's advice is true again. Option C (an apply's own keepalived restart not counting as role changes) is not decided here and stays a separate question.

## Actions

- [x] cli.md, the command (the refusal now needs only `ha:`), and `TestRateReset_QHA29_WorksOnAVIPPair` (1.40.28).
- [ ] Rig proof: phase S `S.flapstorm.rate-reset` on a VIP pair (it returned rc=1 in run 528).
