---
id: Q-VAL-10
title: "Make the validator check pinholes against every zone, as Q-VAL-3 decided?"
status: decided
raised: 2026-11-09
decided: 2026-11-12
decider: owner
blocks: []
spec: [validation.md]
related: [Q-VAL-3]
superseded_by:
---

# Q-VAL-10: Make the validator check pinholes against every zone, as Q-VAL-3 decided?

## Question

Q-VAL-3 (2026-10-27, "recommendation ok") decided that `firewall.inbound[].to` is checked against every LAN zone's prefix. dmzd still refuses a pinhole into any zone but zone 0 (R-VAL-367), because the golden error case `multi-link-zones` pins the old text and the decision was never carried out.

## Context

`reference/golden_errors/multi-link-zones.yml` pins `firewall.inbound[0].to: 2001:db8:2::5 is not inside any LAN's ipv6.prefix`. Making the validator accept a pinhole into zone 1 removes that line from the golden. The nft rule itself works by address, so nothing else changes.

## Recommendation

Carry out Q-VAL-3: check all zones, change the golden, add a Deviations row.

## Decision

Decided 2026-11-12: carry out Q-VAL-3 (option A). Owner, verbatim: "let's make the golden edit". The owner explained Q-VAL-3 first (the check ran only against zone 0's prefix) and then asked for the edit of `reference/golden_errors/multi-link-zones.errors`; it was made as that one-line removal. Built in 1.34.5; test `TestVal_RVAL367_PinholeIntoAnyZone`; row in docs/dev/DEVIATIONS.md.

Earlier: the owner asked for clarity (2026-11-09): "r-val-367: I need some clarity". After the explanation: "we wil circleback to r-val-367". Parked by the owner; it stays open.

## Actions

- [x] The owner confirmed and asked for the golden edit (2026-11-12); done in the same commit as the validator change.
