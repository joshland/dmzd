---
id: Q-CLI-6
title: "dmz-setup --edit and several LAN zones"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md R-CLI-37]
related: [Q-CLI-2, Q-CLI-5]
superseded_by:
---

# Q-CLI-6: dmz-setup --edit and several LAN zones

## Question

`--edit` refuses a config whose `wan:` or `lan:` is a list (several zones), because the interview cannot ask about it. The formula crashes there. Should `--edit` support it?

## Recommendation

Support it eventually; refuse with a clear message until then.

## Decision

Owner (2026-10-27), verbatim: "b. eventually required"

`dmz-setup --edit` has to support the several-zone form eventually. Until then it refuses with exit 2 and says to use `dmzctl` or edit the file.

## Actions

- [x] refuse with a message (internal/ctl/setup)
- [ ] the interview for several zones (after parity; needs the zone and multi-zone HA requirements first)
