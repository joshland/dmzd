---
id: Q-SEC-1
title: "One rule for secret file modes"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/15-security.md, formula:docs/spec/12-apply.md]
related: []
superseded_by:
---

# Q-SEC-1: One rule for secret file modes

## Question

The HA secret accepts any mode without group/other bits (0700 passes; the message says 0600); the sync key must be exactly 0600 or 0400; the dnsdist console key is root:dnsdist 0640.

## Recommendation

Root-owned, no group/other bits, except the console key, which dnsdist must read.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

One rule: secrets are root-owned with no group or other bits; the dnsdist console key is the one exception (root:dnsdist 0640).

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix; messages and error goldens
