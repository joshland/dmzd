---
id: Q-CFG-9
title: "Add firewall.local_ports to reference/gateway.schema.json"
status: decided
raised: 2026-11-30
decided: 2026-11-30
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

Owner (2026-11-30), verbatim: "q-ai-2: option a; q-cfg-9: option a and you have approval to change the golden schema; q-log-4: option c; q-link-1: if systemd support lldp, let's use it; q-sec-7: accept the defaults you outlined.; q-rtg-5: gate owns the content"

For this record: "q-cfg-9: option a and you have approval to change the golden schema". Option A: `local_ports` is added to the `firewall` object of reference/gateway.schema.json as described above; this is the owner's approval for that one change to the schema (the rule of CLAUDE.md that the schema stays the owner's is met by this sentence).

## Actions

- [ ] Owner picks an option; the schema edit is then one named change.
- Note (2026-11-30): the schema edit was not made in the agent session (write to reference/ was blocked by the permission settings); `local_ports` is built in the validator, model and renderer. Still open: the schema edit.
