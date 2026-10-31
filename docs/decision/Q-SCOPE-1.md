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

The rig suite does not cover HA with a bird WAN (docs/TODO.md). Parity is signed off by the rig suite.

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

- [ ] Formula: the validation rule and an error golden (a deviation per Q-PAR-1)
- [ ] `gateway-bird-ha` golden: keep the example valid (bird LAN only) or turn it into an error golden
