---
id: Q-DNS-7
title: "Do lease renewals stay in the names daemon's events?"
status: decided
raised: 2026-11-09
decided: 2026-11-09
decider: owner
blocks: []
spec: [dns-names.md]
related: [Q-DNS-6]
superseded_by:
---

# Q-DNS-7: Do lease renewals stay in the names daemon's events?

## Question

Kea's `run_script` spawns `dmzd dns-hook` for every hook point, renewals included. Skipping `lease4_renew` would save spawns but leave stale expiry times in the ledger, unless the lease-file watch carried renewals (a design change).

## Recommendation

Keep renewals as events (no change), and measure the spawn cost on the rig before touching it.

## Decision

Owner (2026-11-09), verbatim: "q-dns-6: we need the renewals"

Renewals stay. The parked item "skip lease4_renew" is closed.

## Actions

- [x] Streamlining note 5 and the open-work list: the item is closed, no code change.
