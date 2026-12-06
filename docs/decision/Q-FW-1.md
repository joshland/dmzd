---
id: Q-FW-1
title: "The lock-out guard has holes"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md, formula:docs/spec/02-validation.md]
related: []
superseded_by:
---

# Q-FW-1: The lock-out guard has holes

## Question

A single LAN with `to_local` without ssh passes; `firewall.lan_to_local: []` passes; yet `firewall.lan_to_local` without ssh is refused when a zone's `to_local` has ssh (schema.py:1287, 1866).

## Recommendation

One rule: some zone must admit ssh unless `allow_lockout`.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

One rule: unless `allow_lockout` is set, at least one zone admits ssh.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with error goldens
