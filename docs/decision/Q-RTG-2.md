---
id: Q-RTG-2
title: "A BGP neighbor the firewall would block: refuse it, warn, or derive the rule?"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/routing.md R-RTG-5, docs/spec/validation.md, docs/spec/firewall.md]
related: [Q-RTG-1]
superseded_by:
---

# Q-RTG-2: A BGP neighbor the firewall would block: refuse it, warn, or derive the rule?

## Question

Owner (2026-11-16): "How do we handle the creation of internal BGP peers? Since this requires firewall acceptance rules. It should either create a serious validation warning or else an error. There may be reasons to create the warnings only, but it will lead to 1-leg BGP loops if we permit the firewall to block defined peers by default."

## Context

- Before 1.40.5 the firewall had no rule for a neighbor's tcp 179 at all (found by writing the rig phase, not by a user). Since 1.40.5 (R-RTG-5) the input chain **derives** the rule from the config: each neighbor on a directly attached network (a LAN zone, or the WAN) is admitted on tcp 179 from its own address on that interface. The config cannot define a direct neighbor that the firewall blocks.
- **Still blocked, silently:** a neighbor with `multihop` (reached through a route) and any neighbor whose address is on no attached network. The session then works only in the direction this node initiates (the peer's packets are replies, the conntrack accepts them); if the peer is passive, or both sides race, it flaps or never forms: the "one-legged" session. Nothing says so at validation, plan or doctor time.
- No authentication exists (owner, 2026-11-16: reject all auth tokens), so admission is by source address and interface only.

## Options

- **A. Derive the rule where the interface is known (as built), and make every other case an error.** A multihop or unattached neighbor must say how its packets arrive: `via: <zone|wan>` (the rule is rendered on that interface, from the neighbor's address), or `connect_only: true` (this node always initiates, BIRD `passive` off and no inbound rule; stated, not accidental). Neither given: validation error naming the neighbor and both ways out. No silent block.
- **B. As A, but a warning instead of an error for the undefined case.** Keeps old configs valid; leaves the one-legged session possible.
- **C. Always require an explicit `firewall` allowance for BGP** (a service name `bgp` in `lan_to_local`, per zone). Predictable, but two places to state one fact, and the 1-leg loop returns when they disagree.

## Recommendation

**A**, plus two checks that need no schema: `dmzctl doctor` raises an alert when a neighbor's session is not Established while the live ruleset has no admit rule for it (or the rule is in the config and not loaded), and `dmzctl test` gets a read-only check `bgp-admitted`. For direct neighbors also render BIRD `ttl security on` (GTSM), which costs nothing and stops a remote host from posing as an adjacent one. A warning-only mode (B) is a choice for the owner if existing configs matter; no reference example has a multihop neighbor.

## Decision

Owner (2026-11-16), verbatim: "Let's take 1/A for now." Read as: option A, recommendation 1 (the error by default with `via` or `connect_only`). Owner, later the same day, verbatim: "doctor validation should be added since directly editing the gateway.yml is possible/permitted." So recommendation item 2 is built too (1.40.13): the doctor check `routing.bgp-admit`, AL-RTG-2 and `dmzctl test bgp.admitted`. GTSM (item 3) is not decided and stays planned. Built in 1.40.10: schema keys `via` and `connect_only`, the validator error, the derived rule on the `via` interface, `connect_only` renders no rule; R-RTG-5, tests `TestRouting_RRTG5_Validation`, `TestRouting_RRTG5_ViaAndConnectOnly`.

## Actions

- [x] Owner picks A, B or C: A.
- [x] (done, 1.40.10) If A or B: spec R-RTG-5 and validation.md, named tests (validator, renderer, netns), `via` and `connect_only` in the schema and docs/spec/config.md, the doctor alert id in docs/admin/ALERT-CATALOGUE.md, a `dmzctl test` check.
