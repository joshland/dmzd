---
id: Q-HA-14
title: "Which addresses does the Kea HA peer URL use?"
status: decided
raised: 2026-11-09
decided: 2026-11-09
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

The Kea HA peer URL uses the inner ULA addresses by role inside the WireGuard overlay when the overlay is up. The exact fallback when the overlay is down is not decided; the rig phase L8 shows it.

## Actions

- [ ] Render the peer URL from the inner addresses; a rig check in phase L.
