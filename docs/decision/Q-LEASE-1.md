---
id: Q-LEASE-1
title: "Two nodes, no witness: what does a healthy active node do when the standby stops granting the lease?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [R-SW-28]
spec: [formula:docs/spec/11-shared-wan.md 11.14]
related: [Q-LEASE-2, Q-CORE-6]
superseded_by:
---

# Q-LEASE-1: Two nodes, no witness: what does a healthy active node do when the standby stops granting the lease?

## Question

Without a witness the standby grants the active node's lease. A dead standby then looks the same to the active node as a partition.

## Options

- (a) Always fence. Safe, but every standby failure becomes a WAN outage, which defeats HA.
- (b) Keep the WAN while the node's LAN shows life: the carrier is up and some LAN host was heard (ARP/ND or a DHCP request) within `L`. The standby takes over only when it too sees a live LAN and both heartbeat paths have been silent past `L + G`.
- (c) No lease without a witness; keep the as-built behaviour.

## Recommendation

(b), documented as the weaker no-witness guarantee, with "configure a witness" as the advice for certainty.

## Decision

Owner (2026-10-27), verbatim: "take option b"

R-SW-28 is option (b). The case it gets wrong is a LAN split in which each node still hears clients but not the other node on either path; the user documentation states this, and a witness (Q-LEASE-2) removes it.

## Actions

- [x] Write R-SW-28 as option (b) in 11-shared-wan.md 11.14 (done 2026-10-27)
- [ ] dmzd: the LAN-life detector (carrier, ARP/ND, DHCP within `L`) and its status field
- [ ] User documentation: the no-witness guarantee and the LAN-split case
- [ ] Rig: a phase W scenario that kills the standby and checks that the active node keeps the WAN
