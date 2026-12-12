---
id: Q-RTG-8
title: "A neighbor's accept: wider than its zone's remote_networks allow: an error, or narrowed to the zone with a note?"
status: decided
raised: 2026-12-12
decided: 2026-12-12
decider: owner
blocks: [R-RTG-16]
spec: [docs/spec/routing.md R-RTG-15 R-RTG-16]
related: [Q-RTG-7]
superseded_by:
kind:
---

# Q-RTG-8: A neighbor's accept: wider than its zone's remote_networks allow: an error, or narrowed to the zone with a note?

Decision: Option A: an accept entry wider than the zone's allow is narrowed to it with a note; no overlap, or inside deny, stays an error.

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

Owner (2026-12-12), verbatim: "q-rtg-8: I think option a is correct.  We're working at the edge, not the core. An administrator may have a reason to accept a route that isn't permitted through the firewall?  I was thinking of the accept as a "loss limiter" an overarching rule set that established conditions.  The real magic is all in the routing."

The zone's `remote_networks.allow` is the ceiling, the neighbor's `accept:` the loss limiter under it. An accept entry wider than the allow set
is valid and narrowed to it; validate and the plan print the effective set and a note.

Built as (2.1.89), one refinement of option A as written, because option A as written still refused the field configuration that raised the
question (192.168.0.0/16 and 172.16.0.0/12 overlap neither of the zone's /24s): an entry that overlaps no allow network is a note too
("-> nothing on this zone"), so a general list such as private space can be reused. Errors stay for an entry inside the zone's `deny` and for an
`accept:` list in which no entry overlaps the allow set (the neighbor would be believed for nothing; `accept: none` says that). The rendered
accept set is the narrowed one: with `accept:` the renderer writes the accept set alone, so a wide entry unnarrowed would have widened the
import past the zone (`10.0.0.0/8+`).

## Actions

- [x] R-RTG-15, R-RTG-16: the zone is the ceiling, accept the loss limiter; wider or non-overlapping entries are narrowed with a note (2.1.89).
- [x] model.NarrowToBound, validator, `dmzctl validate` note, tests (TestNarrowToBound_QRTG8_TheZoneIsTheCeiling, TestValidateCommand_QRTG8_WideAcceptIsNarrowedWithANote, render and validator rows), bgp-neighbor-accept.yml (2.1.89).
- [x] Release-1.40 is not affected (no `accept:` there).
