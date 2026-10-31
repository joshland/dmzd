---
id: Q-HA-6
title: "Should the BACKUP node keep site-to-site WireGuard peers quiet, as it does the HE tunnel and BGP sessions?"
status: open
raised: 2026-10-31
decided:
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/08-vpn.md]
related: [Q-V6-2, Q-HA-7]
superseded_by:
---

# Q-HA-6: Should the BACKUP node keep site-to-site WireGuard peers quiet?

## Question

With HA and a site-to-site WireGuard partner, both nodes hold the same tunnel key (`/etc/dmz/wg`) and the same peer block, so both dial the partner. Should the
BACKUP node bring the site peers down (or stop them initiating) until it becomes MASTER, as the notify script already does for the HE tunnel (R-HA-11) and the
`dmz_*` BGP sessions (R-BGP)? Raised from dmzd rig run 35 (phase X, `rig-xrig-suite`, 2026-10-31).

## Context

Run 35: sa-a (MASTER) and hostc, site-to-site over the WAN VIP. Both sides report a handshake, yet no traffic crosses (X.S2S.http, banner, icmp, big all fail from
both ends), while the road warrior to the same VIP works. hostc's `wg` shows its peer `sa` at 10.77.9.161, which is sa-b (BACKUP), not the VIP or sa-a. The likely
cause: sa-b also initiates to hostc from its own address; WireGuard follows the latest authenticated source, so hostc sends data to the node that does not hold
the VIP and does not route it. This is inferred from the logs; the node's `wg show` was not captured. Spec 10-ha.md gates only radvd, the HE tunnel and bird
sessions on the VRRP state; nothing gates `dmz-vpn@<ns>` site peers.

## Options

- A: notify script takes site peers down on BACKUP/FAULT/STOP and up on MASTER (like the HE tunnel); a short gap after failover while peers come up.
- B: BACKUP keeps the interface but its site peers have no `endpoint` and no persistent keepalive, so only the partner initiates; faster failover, but the partner must be the initiator.
- C: leave as is and document that site-to-site with HA is unsupported.

## Recommendation

A, as the existing pattern (one active node owns outward-facing state); measure the failover outage in rig phase X against the 20 s soft limit.

## Decision

Not decided.

## Actions

- [ ] Owner chooses an option.
