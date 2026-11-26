---
id: Q-DHCP-6
title: "A DHCP reservation inside the dynamic range: refuse it or accept it"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/dhcp.md R-DHCP-14, docs/spec/validation.md R-VAL-220 R-VAL-453]
related: [Q-DHCP-5, Q-VAL-11]
superseded_by:
---

# Q-DHCP-6: A DHCP reservation inside the dynamic range

## Question

With 2.0.4 (Q-DHCP-5) the field unit's reservations in its relay subnet were refused one by one: `10.12.1.89 is inside the range of relay subnet 10.12.1.0/24; reservations must be outside it`. The rule came from the formula (R-VAL-220, golden_errors `dhcp-range-contains`) and was copied to relay subnets. Owner (2026-11-25), verbatim: "We have a broad range, and some of the reservations we have made static.  I actually don't know if you can reserve addresses outside of the range of the dhcp with kea."

Kea accepts reservations inside and outside a pool; it skips reserved addresses when it allocates. Its one caveat: a client already holding the address keeps it until its lease ends or it renews.

## Options

1. Accept a reservation inside the range everywhere (zone and relay subnets); drop the golden_errors line (recommended).
2. Accept it in relay subnets only.
3. Keep the rule; the admin moves the hosts or shrinks the range.

## Decision

Owner (2026-11-25), verbatim: "Since there is no real way to enforce this with kea, I don't think that we want to keep the rule.  It also would mean moving a host if you decide to pin it's ip address"

What it means: option 1. R-VAL-220 is removed, R-VAL-453 loses its range clause, R-DHCP-14 says what Kea does. No warning is printed: a box with many pinned hosts would repeat it on every validate.

## Actions

- [x] Validator, tests, spec, DEVIATIONS row; 2.0.5.
- [x] `reference/golden_errors/dhcp-range-contains.errors`: its last line removed by the owner, who said (2026-11-25), verbatim: "make the edit to the golden."
