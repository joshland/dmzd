---
id: Q-LOG-2
title: "Odd-signal detection and reporting through the MCP"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/ai.md, docs/spec/logging.md]
related: [Q-LOG-1, Q-HA-21, Q-APPLY-12]
superseded_by:
---

# Q-LOG-2: Odd-signal detection and reporting through the MCP

## Question

The readiness verdict, the role history and the impact class are first versions that real use has to harden. How does dmzd collect the evidence?

## Decision

Owner (2026-11-11), verbatim: "We should have \"odd signal\" detection and reporting from the MCP - packaging and providing some responses to allow refinement and debuggin" and, on the impact class's missing management-access value: "That's fine, and leans on 1a for collecting more evidence".

A future plan, not built: docs/old-docs/design/odd-signals.md. It builds on the event log (Q-LOG-1).

## Actions

- [x] Plan written: docs/old-docs/design/odd-signals.md.
- [ ] Spec in docs/spec/ai.md (the MCP tools) and docs/spec/logging.md (the signal record) when the work starts, after the event log.
