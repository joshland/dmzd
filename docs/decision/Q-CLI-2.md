---
id: Q-CLI-2
title: "`dmz-setup` in the dmzd era"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-37]
related: []
superseded_by:
---

# Q-CLI-2: `dmz-setup` in the dmzd era

## Question

`--edit` drops every key it does not ask about (links, dns, multi-LAN, IPv6, shared WAN, zones, ...) and crashes on a `lan:` list.

## Recommendation

A builder that keeps keys it does not ask about; warn in the formula now.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: the warning now
- [ ] dmzd: a builder that preserves unknown keys
