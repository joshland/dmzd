---
id: Q-RTG-8
title: "A neighbor's accept: wider than its zone's remote_networks allow: an error, or narrowed to the zone with a note?"
status: open
raised: 2026-12-12
decided:
decider: owner
blocks: [R-RTG-16]
spec: [docs/spec/routing.md R-RTG-15 R-RTG-16]
related: [Q-RTG-7]
superseded_by:
kind:
---

# Q-RTG-8: A neighbor's accept: wider than its zone's remote_networks allow: an error, or narrowed to the zone with a note?

Decision: Not decided.

## Question

Q-RTG-7 (option B) made the zone's `remote_networks.allow` the ceiling and said "a neighbor can only narrow what its zone allows"; R-RTG-16
built that as a validation error. On a field unit (2.1.87) three neighbors with `accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]` on a
zone whose allow is `10.12.1.0/24, 10.50.1.0/24` give nine errors and the configuration is refused. The owner, 2026-12-12: "I am not sure this
is the correct model for the accept conditions. We will end up chasing our tails trying to figure out how to expand or contract routing rules.
... the outlying rules of the bgp are about limiting what's possible in a general sense, but this might actually be redudant."

## Context

The zone ceiling is already enforced where it matters: every neighbor on the zone imports through
`if ! (net ~ [ 10.12.1.0/24+, 10.50.1.0/24+ ]) then reject;` (2.1.87), before its own accept set. That line alone would have stopped the
routes leaked on the field units the night of 2026-12-11. So the error protects nothing the import does not; it only makes an admin edit two
lists in step. The two lists also mean different things to an admin: the zone says what may ever be behind it, the neighbor says what it
expects from that peer, often written once as "private space" and reused.

## Options

- **A. Narrow, with a note (recommended).** An `accept:` entry wider than the zone's allow is valid; the neighbor's effective accept set is
  the intersection, enforced by the zone line already rendered. `dmzctl validate` and the plan print the effective set and one note per
  neighbor ("neighbor X: accept 10.0.0.0/8 narrowed to the zone lan0 allow 10.12.1.0/24, 10.50.1.0/24"), not an error. An entry entirely
  outside the allow set (nothing left after the intersection) and an entry inside the zone's `deny` stay errors: those are mistakes, not breadth.
  Cost: a small validator change and the snippet; no golden change (the render is the same).
- **B. Drop the neighbor ceiling.** `accept:` alone governs the neighbor; the zone's allow is the firewall's policy only and is no longer rendered
  into the import. Cost: loses the line that stops a leak when a neighbor's accept is broad; goldens change.
- **C. Keep the error** (today). Cost: the admin keeps two lists in step; the field configuration above stays refused.

## Recommendation

A. The zone is the guarantee ("limiting what's possible in a general sense"), the neighbor is the expectation, and the intersection is what
BIRD already does. Breadth becomes a note; only a list that can never match anything, or that contradicts `deny`, is refused.

## Decision

Not decided.

## Actions

- [ ] R-RTG-16: an accept entry wider than the zone allow is narrowed with a note; an entry with no overlap, or inside deny, stays an error.
- [ ] Validator, `dmzctl validate` effective-set print, TestRouting_RRTG15_RRTG16_AcceptValidation rows, bgp-neighbor-accept.yml snippet.
- [ ] Release-1.40 is not affected (no `accept:` there).
