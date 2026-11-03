---
id: Q-CFG-4
title: "Kernel sysctl management belongs in the gateway.yml schema"
status: decided
raised: 2026-11-03
decided: 2026-11-03
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md, formula:docs/spec/07-ipv6.md, formula:docs/spec/10-ha.md]
related: [Q-HA-9]
superseded_by:
---

# Q-CFG-4: Kernel sysctl management belongs in the gateway.yml schema

## Question

Q-HA-9 needs per-interface IPv6 settings on the HA link (IPv6 on, `accept_ra` 0, `forwarding` 0, the address generation mode), even where IPv6 is otherwise off. Should
the sysctls the daemon renders be a part of the schema, or stay fixed in the renderer?

## Context

The formula renders `/etc/sysctl.d/` from fixed rules per feature (`dmz/render/sysctl.py`; golden files). A global `disable_ipv6` leaves no LL at all.

## Options

- **A. Keep fixed rules**, add the HA exceptions in the renderer. Hidden behaviour, no admin control.
- **B. A `sysctl` section in the schema** (v2 first): named, validated settings, global and per interface; the renderer's own settings are the defaults, an explicit
  entry overrides one where a requirement allows it.

## Recommendation

B.

## Decision

Owner (2026-11-03), verbatim: "sysctl management should be incorporated in the gateway.yml schema in any case."

Owner confirmed (2026-11-03), verbatim: "Q-CFG-4: Option B."

Schema v2 gets a `sysctl` section; v1 is unchanged (so the goldens stay). Which keys are allowed, and which are refused because a requirement fixes them, is settled when
the section is designed, with the error list.

## Actions

- [ ] Design the section (keys, scopes, errors) in docs/design/overlay-api-v2.md or a new design note.
- [ ] Implement in the v2 schema and the sysctl renderer; DEVIATIONS row.
