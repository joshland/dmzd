---
id: Q-VAL-7
title: "`wan.secondary` with a DHCP WAN"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md, formula:docs/spec/03-network.md]
related: [Q-FEAT-1]
superseded_by:
---

# Q-VAL-7: `wan.secondary` with a DHCP WAN

## Question

`wan.secondary` with a DHCP WAN validates and is silently not rendered.

## Recommendation

Refuse it.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok, secondary addresses will probably be desired by some, separate from VIPs. Perhaps we shouldhave this as a feature?"

Refuse it now (formula and dmzd). Static extra addresses on a DHCP WAN, separate from HA VIPs, are raised as a feature: Q-FEAT-1.

Later the same day Q-FEAT-1 decided that dmzd allows them as an admin override; the formula keeps this refusal (a deviation per Q-PAR-1).

## Actions

- [ ] Formula: the rule and an error golden
