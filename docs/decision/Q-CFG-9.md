---
id: Q-CFG-9
title: "Add firewall.local_ports to reference/gateway.schema.json"
status: open
raised: 2026-11-30
decided:
decider: owner
blocks: []
spec: [spec/firewall.md, spec/config.md]
related: [Q-FW-16, R-FW-41]
superseded_by:
---

# Q-CFG-9: Add firewall.local_ports to reference/gateway.schema.json

## Question

`firewall.local_ports` (R-FW-41, Q-FW-16 option B) is built in the validator, but `reference/gateway.schema.json` is the owner's file and does not list the key, so a document that uses it is outside the schema. May the schema gain it?

## Options

- A. Add `local_ports` to the `firewall` object: an array of objects `{proto: tcp|udp, port: integer 1-65535 | string "low-high", from: array of IPv4 CIDR strings, zones: array of strings, comment: string}`, `additionalProperties: false`, default `[]`. No example or golden uses it, so nothing else changes.
- B. Leave the schema as it is until the key is settled after the owner's review of its details.

## Recommendation

A, after the owner has reviewed the key names recorded in Q-FW-16.

## Decision

Not decided.

## Actions

- [ ] Owner picks an option; the schema edit is then one named change.
