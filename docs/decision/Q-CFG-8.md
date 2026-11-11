---
id: Q-CFG-8
title: "Integers as hostnames and hostname labels"
status: decided
raised: 2026-11-10
decided: 2026-11-10
decider: owner
blocks: []
spec: [docs/spec/config.md R-CFG-4, docs/spec/validation.md R-VAL-20, R-VAL-213, R-VAL-274]
related: [Q-CFG-3, Q-CFG-1]
superseded_by:
---

# Q-CFG-8: Integers as hostnames and hostname labels

## Question

Q-CFG-3 made string keys refuse numbers, so `hostname: 123` is refused (golden_errors `hostname-int`, `reservation-hostname-int`, `vpn-peer-name-int`). A label of digits is a valid hostname (RFC 1123), and a short name may be all digits.

## Context

The spec contradicted itself: R-VAL-20 said an integer passes, R-CFG-4 said it is refused; the code refuses. `reference/golden_errors/` and `reference/gateway.schema.json` (which requires strings) are the owner's files.

## Options

- A. Keep refusing; tell the operator to quote it. Safe, but a valid name is an error.
- B. Accept a YAML integer for hostname-like keys (`hostname`, reservation `hostname`, peer `name`) and treat it as its decimal string. Cost: YAML 1.1 reads `007` as octal 7 and `0x1F` as 31, so the name changes silently unless refused.

## Recommendation

B, for YAML integers written in plain decimal only (no leading zero, no sign, no base prefix, no float, no boolean); anything else stays an error that asks for quotes. The name is the decimal string everywhere it is rendered. Interface names (`wan.match.name`) are not hostnames and stay strings.

## Decision

Owner (2026-11-10), verbatim: "I think that integers are valid hostname componentes, and even whole shortnames, therefore we have t support it."

Owner (2026-11-11), verbatim: "can we enforce the usage of strings for hostnames?  can we avoid the issue entirely?  If we ahve leading zeros, they will have to be quote wrapped"

Resolved as option A. A numeric name is a valid hostname and shall work, but it is written as a YAML string (`hostname: "123"`, `name: "007"`). A bare YAML integer stays refused (Q-CFG-3), so nothing is read as octal, hex or a number that loses its leading zeros. An integer-reading variant (option B) was built and reverted on 2026-11-11 before any push. Tests: TestConfig_RCFG4_Validation (cases *-QCFG8).
