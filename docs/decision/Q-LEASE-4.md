---
id: Q-LEASE-4
title: "Does the 11.13 open list stay open for parity, or must dmzd close some of it?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [milestone 1 scope]
spec: [formula:docs/spec/11-shared-wan.md 11.13]
related: []
kind: project
superseded_by:
---

# Q-LEASE-4: Does the 11.13 open list stay open for parity, or must dmzd close some of it?

## Question

11.13 lists what the shared-WAN mode does not do yet (the standby's own internet route, cross-host and reboot runs, real ISP gear, teardown from shared mode, guard hardening, configuration sync).

## Recommendation

Port as built. Teardown comes free with dmzd's stale removal (owned globs). Next is the standby's own internet route. Configuration sync waits for the API.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Port the 11.13 list as built for parity. dmzd's stale removal (owned globs) gives the teardown from shared mode for free. The standby's own internet route is the next item after parity; configuration sync waits for the API.

## Actions

- [ ] Spec 11.13: mark the teardown item as closed by dmzd's stale removal once built
