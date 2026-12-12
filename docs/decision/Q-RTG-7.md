---
id: Q-RTG-7
title: "How does an admin filter BGP without writing filters? (loop protection defaults and the allow/deny scheme)"
status: decided
raised: 2026-12-06
decided: 2026-12-11
decider: owner
blocks: [R-BGP-15, R-RTG-15, R-RTG-16]
spec: [docs/spec/bird.md, docs/spec/routing.md]
related: [Q-RTG-1, Q-RTG-2, Q-VPN-1]
superseded_by:
kind:
---

# Q-RTG-7: How does an admin filter BGP without writing filters? (loop protection defaults and the allow/deny scheme)

Decision: the loop-protection guards as built (accepted); B, per-neighbor accept/announce, prefix_sets and the zone remote_networks bound; zero-config sub-question open, permissive provisionally.

## Question

Owner, 2026-12-06: "Do what you can about loop protection with bgp. See if you can find a scheme for allowing the admin to apply bgp filters without insane configuration requirements."
The design is in [../dev/design/bgp-filters.md](../dev/design/bgp-filters.md). Two things are asked: (1) which loop-protection defaults every BGP session gets (built provisionally,
R-BGP-11 to R-BGP-14, R-RTG-12 to R-RTG-14); (2) the admin vocabulary above those defaults (planned, R-BGP-15, R-RTG-15, R-RTG-16).

## Context

Before this work a `routing.bgp` neighbor with no `import:` ran `import all` (a peer could announce 0/0, martians, or this box's own LAN and be believed), no session had a prefix
limit, and an `export:` filter whose default was `accept` re-exported BGP-learned routes to the next neighbor. A VPN site peer (R-BGP-3) already imported only its
`remote_prefixes`, but a broad remote prefix (10.0.0.0/8) let it announce this box's own LAN back (the colo-wg case of NEXT-RELEASE "Future development").
Writing a BIRD filter per neighbor is exactly the "insane configuration" the owner wants to avoid.

## Options

- A: guards only, no new vocabulary. The admin who wants more writes `routing.filters` (today's language). Cheapest; the admin still writes filters for the common case "this peer may only announce 10.20.0.0/16".
- B: the agreed `remote_networks: {allow, deny, learn: bgp}` of a zone is the trust bound; per neighbor a small vocabulary: `accept:` / `announce:` (a prefix list, a named `prefix_sets:` entry, or `any` / `none` / `connected` / `static`), `max_prefixes`, `allow_default`;
  deny beats allow, a neighbor can only narrow what the zone allows, implicit denies are the box's own networks; validate and plan print the effective accepted and announced sets per neighbor. `routing.filters` stays for the rare case and is applied after the guards. (recommended)
- C: a route-map style policy language (match/set/continue per neighbor). Most powerful; the configuration the owner does not want.

## Recommendation

B. The zero-config result is safe (guards, limit, no re-export, nothing announced); the common case is one line (`accept: [10.20.0.0/16]`); the owner's own trust bound is the single source for who may be believed.
Sub-question for the owner: a neighbor with no `accept:` and no zone `remote_networks` today imports everything the guards allow (permissive, provisional). The strict alternative imports **nothing** until a set is declared. Recommended: permissive with a
validate warning ("neighbor X accepts any prefix"), strict once the zone has `remote_networks` (the owner already wrote a bound).

## Decision

Owner (2026-12-11), verbatim: "q-rtg-7: part 1: recommendations accepted, part2: B."

Part 1: the guards every session gets (0/0 refused unless declared, martians, the box's own networks, `import limit` 1000 with restart, no re-export
unless declared; R-BGP-11 to R-BGP-14, R-RTG-12 to R-RTG-14) stop being provisional. Part 2: option B, the vocabulary of
[../dev/design/bgp-filters.md](../dev/design/bgp-filters.md) section 3 (`accept`, `announce`, `prefix_sets`, the zone's `remote_networks` as the
bound a neighbor can only narrow, validate printing the effective sets) is built (R-BGP-15, R-RTG-15, R-RTG-16). The sub-question (a neighbor
with no `accept` and no zone bound: permissive or strict) was not answered: it stays permissive, as built, with the validate warning, until the
owner says otherwise.

## Actions

- [x] Owner: option B, part 1 accepted.
- [ ] Owner: the sub-question (permissive or strict zero-config); permissive provisionally.
- [x] Spec: the guards' requirements no longer provisional (bird.md 9.6, routing.md).
- [x] Build R-BGP-15, R-RTG-15, R-RTG-16 (2.1.81): R-RTG-15 built, gap (`learn: bgp` bounds the neighbors but does not yet add learned prefixes to the firewall's zone sets); the effective sets print in `dmzctl validate`, not in the plan files. A neighbor on a zone with any `remote_networks` (the list form too) now accepts only that bound by default.
