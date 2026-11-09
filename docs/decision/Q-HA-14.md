---
id: Q-HA-14
title: "Which addresses does the Kea HA peer URL use?"
status: needs-discussion
raised: 2026-11-09
decided:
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

So the decision waits for the inventory and the failure handling in [overlay-dependencies.md](../design/overlay-dependencies.md): what depends on the overlay, what must not, and how each dependent piece fails (the Kea double-serving risk is the hard one). Not decided until the owner has read it.

## Actions

- [ ] The owner reads docs/design/overlay-dependencies.md and answers its two questions.
- [ ] Then: render the peer URL from the inner addresses, the failure handling per piece, a rig check that cuts only UDP 51910 (phase L8).
