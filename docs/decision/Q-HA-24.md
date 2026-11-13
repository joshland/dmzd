---
id: Q-HA-24
title: "HA with a bird WAN: lift the schema 2 refusal and move the reference to schema 2"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: []
spec: [ha.md, bird.md, not-built.md]
related: [Q-HA-2, Q-SCOPE-1, Q-HA-23]
superseded_by:
---

# Q-HA-24: HA with a bird WAN: lift the schema 2 refusal and move the reference to schema 2

## Question

R-HA-22 (Q-HA-2, Q-SCOPE-1) refused HA with `wan.mode: bird` in a schema 2 document because it had never run on a rig; Q-HA-23 (R-HA-32) refused schema 1 HA with that one exception, so `reference/examples/gateway-bird-ha.yml` stayed schema 1. Both rules point at each other. What happens to HA with a bird WAN?

## Decision

Owner (2026-11-13), verbatim: "bird remains untested ad unvetted, it must be moved to schema-2, and we will eventually implement it"

- Schema 2 accepts HA with `wan.mode: bird` (the R-HA-22 refusal is lifted). It is rendered and unit-tested only: no rig proof, and bird itself stays untested and unvetted (R-BGP-9 stays open; docs/spec/not-built.md).
- Schema 1 HA is refused with no exception (R-HA-32). `dmzctl setup` writes `schema_version: 2` whenever it enables HA.
- `reference/examples/gateway-bird-ha.yml` is `schema_version: 2`; its golden `plan.json` is regenerated (the owner allowed editing the HA examples, 2026-11-12 and 2026-11-13).

## Actions

- [x] Refusal lifted, schema 1 carve-out removed, example and golden moved (1.34.15; TestHA_RHA22_QHA24_BirdWanAcceptedInV2, TestHA_RHA32_QHA23_Schema1Refused, TestHA_RHA32_QHA23_ExamplesRenderSchema2).
- [ ] Implement and vet bird for HA on the rig (later; owner: "we will eventually implement it").
