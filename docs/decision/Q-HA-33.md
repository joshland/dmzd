---
id: Q-HA-33
title: "Plan, preflight, execute for every pair shape, and a single box born pair-ready (its own and its VIP addresses in place, the secondary's pre-filled)"
status: decided
raised: 2026-11-26
decided: 2026-11-26
decider: owner
blocks: []
spec: [docs/spec/cli.md (R-CLI-76 to R-CLI-80), docs/spec/ha.md, docs/spec/config.md]
related: [Q-HA-32, Q-HA-11, Q-HA-12, Q-CLI-19]
superseded_by:
---

# Q-HA-33: Plan, preflight, execute, and a single box born pair-ready

## Question

Owner (2026-11-26), verbatim, on a plan step before `ha add`: "What do you think about one additional step - "dmzctl ha convert plan", which write's a planning document, IPs for both sides, VIP setup, other planned transitions just to make a non-threatning prep attempt?"

And, verbatim: "ok, goal would be plan -> generate the doc.  Some kinda preflight validation would be useful as well, and then the execution phase.  We could potentially use the same approach for vip-ha.  I think that for building single nodes which we plan to use with vip-ha, we should encourage admin to _begin_ with the single host, with it's local addresses and the vip addresses in place. It would evenbe acceptable to use that initial setup with documented and pre-filled secondary node addresses in place, which could then immediatley be used with preflight and adoption execution"

Two parts: (1) the phases of adding a node, for the shared-WAN and the VIP shape alike; (2) how a single box is built when a pair is planned, so that adding the second node later changes as little as possible on the box in service.

## Context

- `dmzctl ha add` (2.0.6, Q-HA-32) does plan, checks and execution in one run, shared WAN only; its riskiest step is the primary's own change: the LAN address becomes the VIP held by keepalived, a node address is added, NICs are renamed, and the LAN drops for seconds (V15, V16).
- A pair's primary with its peer absent already works: after a 3 s listen it becomes active and holds the VIPs (HA-CONVERT.md "If the secondary is not available"); today that is alarmed (AL-HA-16, `ha status` NOT ready), because it is treated as a fault.
- `ha convert --shape vip` exists; the VIP shape needs three WAN addresses (each node's and the shared one).

## Part 1: the phases

`dmzctl ha plan [LOGIN@HOST]` → `dmzctl ha preflight LOGIN@HOST` → `dmzctl ha add LOGIN@HOST`, the same three for `--shape shared` and `--shape vip`.

- **plan** (changes nothing, needs no second box): writes a markdown document, the address table for both nodes (own LAN, LAN VIP, HA link, WAN own/shared, IPv6, every zone), the NIC renames, the services added, the files that change and the link drops, the outside to-dos (relays to both own addresses, BGP neighbors), the refusals that apply today, the windows and the undo. With `LOGIN@HOST` it adds the second box's read-only facts (host key, Arch, NICs, clock, disk).
- **preflight** (changes nothing on the primary): `ha add`'s steps 1 to 7: install dmzd on the second box (asked), the wire match, every check, both documents written to files; stops before "Go ahead?". It may be run as often as wanted.
- **add**: as today; it re-runs the preflight itself and refuses when the result differs from the last plan or preflight in an address or a NIC (no surprises between the reviewed document and the change).

## Part 2: a single box born pair-ready

- **A. A pair with its secondary planned** (recommended). The single box is configured as the primary of a pair from day one: its own LAN (and, for VIP, WAN) address, the VIPs that the clients use, the HA link and the secondary's addresses and hostname pre-filled in a new `ha.secondary: {status: planned, hostname, lan, wan, ha}` block. It runs keepalived and the guard alone and holds the VIPs; `planned` turns the absent peer from an alarm into a state (`ha status`: "secondary planned, not added"; no AL-HA-16). Adding the second node is then only the secondary's side (its document derived from the primary's, which names it already) plus pairing; the primary's addresses, VIPs and NIC names do not move, so the box in service sees no LAN drop. `dmzctl setup` and webbs offer "a pair later" when building a single box; `ha plan` works on such a box without the second one.
- **B. A standalone document with documented secondary addresses only** (comments or a `planned:` note): nothing changes in the runtime, but the conversion still moves the LAN address onto keepalived later.
- **C. Keep today**: start standalone, convert later.

## Recommendation

Part 1 as written; Part 2 option A, for both shapes. For the shared-WAN shape A also means the WAN NIC is set up as `wan0p` with `wan0` on top from the start. Order of work: `ha plan` (small, from what `ha add` computes), then `preflight` as `ha add`'s first half, then the `planned` secondary (schema, validation, `ha status`, alarms, setup/webbs), then `ha add --shape vip`.

## Decision

Owner (2026-11-26), verbatim: "I think that Part 2 makes best sense with option A.  It doesn't reduce the ability to promote a single to a pair, but it lets admins intentionally prepare for pair deployment without a lot of change."

What it means: Part 1 as the owner described it (plan, preflight, execute; the same for the VIP shape). Part 2 option A: a single box may be built as the primary of a pair whose secondary is `planned`, its own addresses, the VIPs and the secondary's pre-filled addresses in place; promoting an ordinary standalone box (`ha add`, `ha convert`) stays.

## Actions

- [x] Owner: Part 1 and Part 2 option A (2026-11-26).
- [x] `dmzctl ha plan` (R-CLI-81, 2.0.7).
- [ ] `ha preflight` (the first half of `ha add`), then the `planned` secondary (schema, validation, `ha status`, alarms, setup and webbs), then `ha add --shape vip`.
- [ ] Spec, contract (ha-add.md grows the plan and preflight), tests, local bed scenarios (a planned-pair single box adds its secondary with no LAN drop).
