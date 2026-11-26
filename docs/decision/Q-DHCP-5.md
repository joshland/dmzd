---
id: Q-DHCP-5
title: "Reservations for clients in a relay subnet"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/dhcp.md R-DHCP-13, docs/spec/validation.md R-VAL-453, docs/spec/config.md R-CFG-52]
related: [Q-DHCP-2, Q-VAL-11]
superseded_by:
---

# Q-DHCP-5: Reservations for clients in a relay subnet

## Question

The field unit imported its Kea reservations (`tools/kea-reservations.py`) and every one in a relayed subnet was refused: `lan.dhcp.reservations[0].ip: 10.12.1.21 is outside 10.76.2.0/24`. R-CFG-52 (Q-DHCP-2) left reservations in a relay subnet out, and not-built.md listed them. Owner (2026-11-25), verbatim: "ok, this is an interesting problem - I am trying to make reservations for remote subnets."

## Options

- **A. No new key** (built): a reservation in the zone's `dhcp.reservations` may sit in one of the zone's relay subnets; Kea gets it in that subnet. `dmzctl dhcp reserve` works unchanged.
- **B. A `reservations` list per relay subnet entry**: closer to Kea's shape, but a second place to look, and `dhcp reserve` would need a subnet flag.

## Decision

The owner asked for the reservations ("I am trying to make reservations for remote subnets") under the standing go-ahead of 2026-11-25 ("you have permissions to charge ahead with all speed"); built as A, the one with nothing new to learn. The owner may still choose B.

## Actions

- [x] R-DHCP-13, R-VAL-453, R-CFG-52 amended, not-built.md; the validator and the Kea renderer with tests; 2.0.4.
