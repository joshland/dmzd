---
id: Q-HA-22
title: "How does a classic VIP pair pair its nodes, and what is rendered before it has?"
status: decided
raised: 2026-11-12
decided: 2026-11-12
decider: owner
blocks: [S-7, R-SW-43]
spec: [shared-wan-lease.md, ha.md]
related: [Q-HA-9, Q-HA-10, Q-HA-14, Q-HA-17, Q-HA-19, Q-HA-20]
superseded_by:
---

# Q-HA-22: How does a classic VIP pair pair its nodes, and what is rendered before it has?

## Question

Q-HA-17 put the overlay (`wgha0`) in every HA pair, and Q-HA-14 removed `overlay: false`. Pairing (R-SW-38, commit-then-reveal, Q-HA-20) exists only over the link-local transport, so a classic VIP pair, which has no link-local path, has no way to pin its peer's key and so no overlay. S-7 stopped here (found by the S-7 work of 2026-11-12). Two things need an answer:

1. How does a pair with no link-local path pair?
2. Until it is paired there is no overlay, so what do the Kea HA peer URL and the conntrackd addresses render as?

## Options

For 1:

- A. `dmzctl ha pair` also runs over `ha.peer` (the pair's IPv4 HA addresses): the same commit-then-reveal and six-digit code, carried over the HA link's unauthenticated address, with the confirmation by the operator on both nodes as the protection (Q-HA-20's exchange does not need a trusted channel).
- B. Pin by configuration only: `ha.peer_key` (already allowed in link-local mode) becomes the way for a VIP pair, with the key shown by `dmzctl ha status` on the other node. No new protocol; the operator copies a key.
- C. Both: A as the normal path, B for an automated build.

For 2:

- X. Until paired, render what is rendered today (the HA address for Kea HA, conntrackd on the HA address), and switch to the inner addresses at the first apply after pairing. The unauthenticated ports are open on the HA link until then.
- Y. Render nothing for Kea HA and conntrackd until paired: no DHCP failover and no state sync until the operator pairs. Safer, but a freshly bootstrapped pair is not failover-ready until then (R-HA-27 would say so).

## Recommendation

1: C. 2: X with a `NOT ready` reason in R-HA-27's verdict ("not paired: Kea HA and state sync are on the HA address"), because Y leaves a new pair with no state sync and no DHCP failover, and X's exposure ends at pairing, which bootstrap can perform itself.

## Decision

Owner (2026-11-12), verbatim: "i think that the easy gap is to simply use ipv6ll for vip-ha and shared-ha and remove any division/bifurcation here."

Reading, to be confirmed by the owner when the spec change lands: every HA pair, VIP-HA and shared-HA alike, uses the IPv6 link-local transport (today's `ha.link.mode: linklocal`) and the one pairing (R-SW-38) and overlay (R-SW-39) path. The `v4` mode and the classic/link-local division go away, so there is no pairing exchange over `ha.peer`, no `ha.peer_key` split by mode, and no "render before paired" fork beyond what a link-local pair does before it is paired. This answers question 1 (neither A, B nor C: the problem disappears) and removes the need for X or Y in question 2.

What follows (the spec change that makes this decided):

- `ha.link.mode` loses `v4`; the default becomes link-local (schema 2). Whether `ha.link.mode` survives as a key at all is the owner's call (proposed: it goes, as `overlay` did).
- The HA examples carry no `ha.link` and rely on the old default, so their goldens change (VRRP, Kea HA, conntrackd, nft HA rules, sysctl); `reference/examples` stays the owner's and the golden rules apply.
- A pair needs a dedicated or VLAN HA link that carries IPv6 link-local; the rig's rig-1 (isomesh) and rig-sa links must be checked for it. `dmzctl bootstrap` already pairs through `ha pair` (step `linkpair`).
- Existing classic pairs need the upgrade step (Q-HA-19 mixed-version rule) that pairs them.
- S-7 and R-SW-43 are rewritten on this basis, and S-7's Kea/conntrackd-on-inner-addresses golden work follows.

## Actions

- [x] The owner answered (2026-11-12): link-local for every pair.
- [ ] Then: remove `v4` from ha.link.mode, rewrite R-SW-43/S-7, the render change with golden updates, the upgrade step for existing classic pairs (Q-HA-19), a rig block (phase L8 on a VIP pair, block L2).
