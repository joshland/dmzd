---
id: Q-FW-2
title: "`hold_ssh: lan` with a shared WAN admits ssh on the underlay"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md, formula:docs/spec/11-shared-wan.md, formula:docs/spec/15-security.md]
related: []
superseded_by:
---

# Q-FW-2: `hold_ssh: lan` with a shared WAN admits ssh on the underlay

## Question

While the hold ruleset is in force, the WAN group is `wan.name` only (firewall.py:475), so with a shared WAN ssh is admitted on the underlay (the ISP-side NIC). Verified in the code.

## Recommendation

Add the underlay to the WAN group; a security fix for the formula now.

## Decision

Owner (2026-10-27), verbatim: "recomendation ok"

Security fix in the formula now: the hold ruleset's WAN group includes the underlay.

## Actions

- [x] Formula fix (dmz/render/firewall.py `hold`), a unit test, R-FW-6 and the 04 deviation (2026-10-27). No golden changed: every golden uses `hold_ssh: all`, so no golden needed changing and no R-SEC entry was added (R-FW-6 carries it)
