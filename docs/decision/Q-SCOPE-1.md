---
id: Q-SCOPE-1
title: "HA with a bird WAN has never run on the rig: test it or refuse it?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [parity sign-off]
spec: [formula:docs/spec/09-bird.md, formula:docs/spec/10-ha.md]
related: [Q-HA-2]
superseded_by:
---

# Q-SCOPE-1: HA with a bird WAN has never run on the rig: test it or refuse it?

## Question

The rig suite does not cover HA with a bird WAN (no rig run of HA with a bird WAN exists; docs/spec/bird.md). Parity is signed off by the rig suite.

## Options

- Rig-test it before parity (J1/J2, then a phase B scenario).
- Make validation refuse it until it is tested.

## Recommendation

Refuse it in validation now (one rule, one error golden); lift the refusal with the rig test.

## Decision

Owner, first answer (2026-10-27): (not answered directly; Q-HA-2, whose recommendation is this one, was answered "recommendation ok")

Owner (2026-10-27), verbatim: "recommendation ok"

Refuse HA with a bird WAN in validation (formula and dmzd), with an error golden; lift the refusal when a rig run passes. Same as Q-HA-2.

## Actions

- [x] dmzd only (the formula is frozen): the validation rule for schema 2 documents (1.28.0, TestHA_RHA22_QHA2_BirdWanRefusedInV2); the formula's error golden is not added (reference/ is not edited)
- [x] `gateway-bird-ha` stays valid (schema 1): parity; the refusal is for schema 2
