---
id: Q-HA-28
title: "What do Kea HA and conntrackd render while the overlay is not up, and when does the move to the inner addresses happen?"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [R-SW-43, S-7]
spec: [shared-wan-lease.md, ha.md, dhcp.md]
related: [Q-HA-14, Q-HA-17, Q-HA-18, Q-HA-22]
superseded_by:
---

# Q-HA-28: What do Kea HA and conntrackd render while the overlay is not up, and when does the move to the inner addresses happen?

## Question

R-SW-43 moves Kea's HA peer URL and conntrackd onto the inner addresses of `wgha0` and removes the native tcp 8000 and udp 3780 rules. Two records disagree on what happens before the pair is paired (no pin, so no `wgha0`):

- Q-HA-17 (decided): "Until a pair is paired, Kea HA and state sync do not run, and the status says so."
- Q-HA-22 (owner's reading, 2026-11-12): no "render before paired" fork beyond what a link-local pair does before it is paired; its original recommendation X rendered the HA address until paired.

The inner addresses are derived from the vrid, so the URLs can be rendered before pairing, but Kea's `this-server-name` peer entry is the address its HA listener binds to: on an address of `wgha0` that does not exist yet, Kea fails to start, and an unpaired new pair has no DHCP at all. "Do not run" for Kea means no HA hook on either node, and then both nodes answer DHCP (double serving). The move also needs the Kea takeover gate wired (R-HA-33: the library exists, no daemon sets `Guard.KeaGate`, and the command that holds a hot-standby server out of partner-down is unproven until the rig phase L8), or an overlay outage while both nodes are alive lets the standby take over.

## Options

- X. Render the HA address (today) until the overlay is active, the inner addresses from the first apply after pairing; the native ports are open on the HA link until then and removed when the overlay is active (the render already branches on `Overlay.Active()`). The reference goldens (no pin) do not change. `dmzctl ha status` / R-HA-27 says "not paired: Kea HA and state sync are on the HA address".
- Y. Render the inner addresses always; Kea and conntrackd start after `wgha0` (a unit ordering, and a Kea start that retries). No DHCP and no state sync until paired. Every HA golden changes.
- Z. As X, and the standby's Kea is held out of service (no listener) until paired, so a new pair serves DHCP from the primary only.

And, independent of the above, the order: build the move only after the Kea gate is wired and proven (rig L8), or before.

## Recommendation

X, built after the Kea gate is wired and the rig has chosen its command. X is the only option with no window without DHCP, and its exposure ends at pairing, which bootstrap performs. Z is a later refinement.

## Decision

Owner, 2026-11-13: "q-ha-28: option Z".

Option Z: as X (render the HA address until the overlay is active, the inner addresses from the first apply after pairing, the native ports removed when the overlay is active), and the standby's Kea is held out of service (no listener) until the pair is paired, so a new pair serves DHCP from the primary only. The owner did not answer the order question (build the move before or after the Kea gate is wired and proven in rig L8); the recommendation stands (after) until the owner says otherwise.

## Actions

- [x] The owner answers (Z).
- [x] Built (1.35.3, R-SW-43): the Kea and conntrackd render on the inner addresses when the overlay is active, the native rules removed, the standby's Kea held until paired, the Kea gate wired (`DMZ_KEA_GATE`, default on), the R-HA-27 pairing line; no example is pinned, so no golden changed.
- [ ] The rig: N13 on a paired pair (cut only UDP 51910), the Kea command, conntrackd on the inner IPv6 addresses and the start order.
