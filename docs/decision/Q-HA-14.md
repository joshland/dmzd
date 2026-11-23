---
id: Q-HA-14
title: "Which addresses does the Kea HA peer URL use?"
status: decided
raised: 2026-11-09
decided: 2026-11-12
decider: owner
blocks: []
spec: [shared-wan-lease.md]
related: [Q-HA-9, Q-HA-10]
superseded_by:
---

# Q-HA-14: Which addresses does the Kea HA peer URL use?

## Question

R-SW-39 (gap): the Kea hot-standby peer URL does not use the inner overlay addresses of the link-local transport.

## Recommendation

Use the inner overlay addresses, so Kea's HA traffic rides the pinned, keyed tunnel and does not depend on the LAN.

## Decision

Owner (2026-11-09), verbatim: "r-sw-39: Ideally inner-overlay address"

The direction (inner address) stands. The owner added (2026-11-09), verbatim: "q-ha-14: we need clear understanding of th e overlay dependent pieces and how to deal with it failing"

So the decision waits for the inventory and the failure handling in [overlay-dependencies.md](../dev/design/overlay-dependencies.md): what depends on the overlay, what must not, and how each dependent piece fails (the Kea double-serving risk is the hard one). Not decided until the owner has read it.

### Note of 2026-11-10 (from Q-HA-17 and Q-HA-18)

- [Q-HA-17](Q-HA-17.md) put the overlay in every HA pair, classic VIP pairs included, with Kea HA and conntrackd on the inner addresses. So this record's direction (inner addresses) now applies to every pair.
- [Q-HA-18](Q-HA-18.md) made the guard the single HA authority. That fits overlay-dependencies.md's Kea option (a): the guard keeps the standby's Kea from taking over while it hears the peer on a native path.
- Owner (2026-11-10), verbatim: "q-ha-14: confirm option a". **Kea: option (a) is decided.** The guard (Q-HA-18) gates the standby's Kea takeover: while the
  guard hears the peer on any native path, the standby's Kea is held from partner-down (Kea `ha-maintenance` or its auto-failover settings driven by the guard).
  The peer URL uses the inner overlay addresses in every pair. Rig: cut only the overlay port and assert that exactly one DHCP server answers.
- Remaining for the owner:
  - Decide whether `overlay: false` survives. Proposed: refused for HA pairs after one deprecation release, because an opted-out pair brings the unauthenticated tcp 8000 and udp 3780 back. This replaces the earlier proposal to keep it as the documented fall-back.

### Note of 2026-11-12 (owner confirms option (a), names a fall-back)

- Owner (2026-11-12), verbatim: "I mean to say I think for q-ha-14, for the question in overlay-dependencies, I think that option (a) is best, I don't know if there are other serious concerns.  If this isn't suitable, then the next phase is a path for the sysadmin to remove kea from the firewall and stream dns updates via the dmzd api using a local script and kea-hook or something"
- Kea option (a) stands (it was decided on 2026-11-10; this confirms it). Nothing changes in the spec.
- The fall-back is a direction only, not planned work: if the guard-gated takeover proves unsuitable on the rig (phase L8: cut only UDP 51910, exactly one DHCP server answers), the next step is a supported way to run DHCP off the firewall, with DNS names for leases streamed to dmzd's API by a local script driven by a Kea hook. It would need its own record (API write scope for lease names, R-DNSN interaction) and depends on Q-API-1.

### Decision of 2026-11-12: `overlay: false` goes

- Owner (2026-11-12), verbatim: "I think that overlay: false needs to go.  It's added complexity and there is no fleet to worry about."
- The option is removed outright, with no deprecation release (there is no fleet, so nothing to migrate). Every HA pair in `ha.link.mode: linklocal` has the overlay once its peer is pinned; Kea HA and conntrackd use the inner addresses, so the unauthenticated tcp 8000 and udp 3780 never ride the HA link. A config that sets `ha.link.overlay` is refused with an error that says the key is gone.
- The work is part of S-7 and A-2 (spec R-SW-39, `internal/model/linkoverlay.go`, `internal/validate/halink.go`, `internal/config/schema_v2.json`, `internal/sysctl/schema.go`, QUICKSTART, BOOTSTRAP, design/ha-linklocal.md). It touches no golden unless an example sets the key (to check at that step); `reference/gateway.schema.json` stays the owner's, so the owner is asked to drop the key there.

## Actions

- [ ] The owner reads docs/dev/design/overlay-dependencies.md and answers its two questions.
- [ ] Then: render the peer URL from the inner addresses, the failure handling per piece, a rig check that cuts only UDP 51910 (phase L8).
