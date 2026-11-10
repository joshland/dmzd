---
id: Q-HA-17
title: "Authenticate Kea HA and conntrackd on the HA link (re-open SR-008)?"
status: open
raised: 2026-11-09
decided:
decider: owner
blocks: [S-7 (docs/REMEDIATION_PLAN.md)]
spec: [security.md, ha.md, dhcp.md]
related: [Q-HA-14, Q-HA-9, Q-FEAT-4]
superseded_by:
---

# Q-HA-17: Authenticate Kea HA and conntrackd on the HA link (re-open SR-008)?

## Question

security.md section 5 records the SR-008 parts "MAC pinning, Kea HA basic-auth, WireGuard on the HA link" as "decided not to do". The `wgha0` link-local
overlay now exists (Q-HA-9, 1.20.0). Does that acceptance still hold (review item S-7)?

## Context

- Kea HA talks plain HTTP to the peer on tcp 8000 with no authentication (golden `kea-dhcp4.conf`, the `high-availability` peers). conntrackd syncs
  on udp 3780, also unauthenticated.
- R-SEC-8 limits both to the HA interface and the peer address. It also says the HA link "shall be a direct cable or a VLAN nothing else uses", but that is
  documented, not enforced.
- A rogue node on the HA link (threat e in security.md) that spoofs the peer address can send Kea HA commands and lease updates, and inject conntrack entries.
- Q-HA-14 is already asking which addresses the Kea peer URL uses and how each overlay-dependent piece fails. This question is about authentication, and its
  answer has to fit with Q-HA-14's.

## Options

- A. **Both onto the overlay.** Kea HA URLs and conntrackd use the `wgha0` (or admin overlay) addresses, so WireGuard authenticates them. Failure behaviour when
  the overlay is down follows Q-HA-14's answer.
- B. **Kea basic auth (or TLS) on the HA link; conntrackd stays.** The credential is a pair secret, sealed as in Q-HA-13 and rotated as in Q-HA-15. Closes the
  Kea part only.
- C. **Keep the acceptance** and enforce the dedicated link instead: validation refuses an HA interface that carries any other zone or address.

## Recommendation

A, decided together with Q-HA-14. The overlay was built to carry the pair's control traffic, and it authenticates everything that moves onto it. B leaves
conntrackd, which can inject state into the firewall, open. C depends on cabling the box cannot see.

## Decision

Not decided.

## Actions

- [ ] The owner picks A, B or C (with Q-HA-14).
- [ ] security.md section 5: the SR-008 row updated; R-SEC-8 amended.
- [ ] Kea and conntrackd golden changes for the HA examples; a DEVIATIONS row.
- [ ] Rig: the HA failover and lease-sync blocks with the overlay up and down.
