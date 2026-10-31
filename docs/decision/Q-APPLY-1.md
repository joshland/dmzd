---
id: Q-APPLY-1
title: "The rollback timer: default, and whether every apply must be confirmed"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: [R-APPLY-52, R-APPLY-53]
spec: [formula:docs/spec/12-apply.md part B]
related: [Q-APPLY-3, Q-APPLY-4, Q-RIG-1]
superseded_by:
---

# Q-APPLY-1: The rollback timer: default, and whether every apply must be confirmed

## Question

How long does dmzd wait for a confirm before it rolls back, and must every apply be confirmed, by every client (CLI, API, Terraform, the rig)?

## Context

The formula has no rollback timer; dmzd adds one (R-APPLY-52/53). The rig harness has its own, separate 40-minute dead-man timer around each test block; that is not a model for the product's default.

The choices that need a decision:

1. **The default window.** Too short and a slow operator gets rolled back mid-check; too long and a locked-out user waits. Router OSes that have this ("commit confirmed") use minutes, commonly 10.
2. **Is confirm always required?** A DNS override or a DHCP reservation cannot cut access; a firewall, address or link change can. Options: (a) every apply arms the timer; (b) only plans whose effects can cut management access arm it, judged from the plan; (c) the caller chooses, with confirm as the default.
3. **Non-interactive clients.** Terraform and scripts cannot wait for a human. A client can confirm by itself once it proves it still reaches dmzd: after apply it opens a **new** connection and calls confirm. A change that cut access makes that call fail, and the timer rolls back.
4. **A second apply while one is unconfirmed.** Refuse it, or allow it and roll both back together.

## Options

- Default 5 minutes, configurable per apply between 1 and 60 minutes.
- Every apply arms the timer (no risk classification to get wrong).
- `dmzctl`, the API clients and the rig confirm automatically over a new connection unless `--manual-confirm` is given; the WebUI asks the user.
- A second apply is refused until the first is confirmed or rolled back.

## Recommendation

All four options above together. The rig then exercises the same timer as users, and A8 tests dmzd's rollback with a deliberate break.

## Decision

Owner, first answer (2026-10-27), verbatim: "Needs more discussion"

Owner (2026-10-27), verbatim: "recommendataion ok"

As recommended:

1. The rollback window defaults to **5 minutes**, settable per apply between 1 and 60 minutes.
2. **Every apply arms the timer**; there is no risk classification.
3. `dmzctl`, the API clients (Terraform, scripts) and the rig **confirm automatically over a new connection** after the apply, unless `--manual-confirm` is given; the WebUI asks the user.
   A change that cut access makes the confirm fail, and the timer rolls back.
4. **A second apply is refused** while one is unconfirmed.

## Actions

- [ ] Spec 12 part B: R-APPLY-52/53 with these four rules
- [ ] Rig: A8 against dmzd's own timer once dmzd runs on the rig
