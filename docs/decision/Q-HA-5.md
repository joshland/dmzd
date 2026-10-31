---
id: Q-HA-5
title: "The guard's control socket on exit, and the reload race"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/11-shared-wan.md 11.10, formula:docs/spec/13-cli.md R-CLI-36]
related: []
superseded_by:
---

# Q-HA-5: The guard's control socket on exit, and the reload race

## Question

Should `dmz-ha-guard` remove its control socket when it exits (the formula leaves it)? And a reload that moves the sync address while the listener hook runs could mark the old address bound.

## Recommendation

Keep the formula's behaviour for the socket; fix the race.

## Decision

Owner (2026-10-27), verbatim: "I am ambivalent about the socket, but fix the race"

The socket stays as the formula leaves it. The race is fixed: a generation counter makes a listener call that started before a rebind request leave the new address to be bound again.

## Actions

- [x] `internal/ha`: listenerGen; `TestGuard_ReloadDuringListenerCall`
