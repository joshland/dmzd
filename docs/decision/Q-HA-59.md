---
id: Q-HA-59
title: "Without an external cache the standby echoes the active node's flows back and live NAT entries are lost: go back to the external cache?"
status: decided
raised: 2026-12-12
decided: 2026-12-13
decider: owner
blocks: []
spec: [docs/spec/ha.md 10.5 (R-HA-12, R-HA-49)]
related: [Q-HA-47]
superseded_by:
kind:
---

# Q-HA-59: Without an external cache the standby echoes the active node's flows back and live NAT entries are lost: go back to the external cache?

Decision: A: back to the external cache on VIP and shared-WAN pairs; the MASTER step commits again. Split-ha keeps no external cache (R-SPLIT-7).

## Question

Q-HA-47 1B (2.1.43) runs conntrackd with `DisableExternalCache on`. The owner's condition was "assuming that doesn't create the failed NAT problem".
Under steady load, with no failover, it does: on rig-1 (vip-ha) about 0.7 to 0.9 % of new HTTP connections through the pair fail (report-136, INV-8).
Stopping conntrackd on both nodes for one run removes the loss completely. 1B has to be undone or changed.

## Context

Rig-1, phase S, 20 min, about 200 new connections a second through the active node (hosta), no failover, no HA state change:

| Run | conntrackd | Requests | Failed |
|---|---|---|---|
| 1686 | on (1B) | 136194 | 990 (0.722 %) |
| 1690 | on (1B) | 124989 | 1103 (0.875 %) |
| 1691 | stopped on both nodes | 240008 | 0 |

conntrackd's own counters in run 1690 show the echo. On the **active** node, `external inject` created 110243, updated 221065, destroyed 5350;
the active node inserted 110253 entries of its own. So every flow the active node made came back from the standby and was written into its
table again, and 5350 deletions came back as well. The standby counted 110715 in its *internal* cache: it treats the entries it injected as its own
and syncs them back. A lost entry breaks the NAT of a live connection: the server's reply matches no mapping, the client waits out its timeout,
and its FIN is invalid (about 21 invalid packets per failed request; every invalid packet sampled was such a FIN).

The correction in Q-HA-47 measured the commit at 0.036 s or less on every rig takeover: 1B saves almost no outage.

## Options

- **A: back to the external cache** (Q-HA-47 1A, conntrackd.conf without `DisableExternalCache`, notify.sh commits on MASTER as before 2.1.43). The
  echo is impossible: the peer's entries stay in userspace until a takeover. Costs the commit step again (0.036 s or less measured), and the R-HA-36
  readiness count goes back to reading the external cache. Goldens: every HA example's conntrackd.conf and notify.sh.
- **B: keep 1B and stop the echo.** conntrackd has no setting that makes the standby's sync one-way, so dmzd would have to keep the standby's
  conntrackd from sending (for example a notify step on BACKUP), unproven and outside conntrackd's documented use; the KVM bed and both rigs first.
- **C: keep 1B as it is.** About 0.7 % of new connections lost on a busy pair. Not recommended.

## Recommendation

A. It removes the cause rather than working around it, the outage it costs back was measured as negligible, and it is the configuration the field
units ran before 2.1.43. The proof: phase S on rig-1 with 0 failed requests and the failover suite on rig-1 and rig-sa with irtt.

## Decision

Owner (2026-12-13), verbatim: "q-ha-59: back to option A"

What it means: conntrackd.conf of a VIP or shared-WAN pair has no `DisableExternalCache` again; notify.sh starts `conntrackd -c` beside the WAN pivot,
the MASTER step waits for it before the heal (`--why "VRRP MASTER, after the commit"`), and BACKUP and FAULT shorten the kernel timers as before 2.1.43
(R-HA-12, R-HA-9, R-HA-49). The readiness count (R-HA-36) reads the external cache again; it already handled both forms. Scope: a split-ha pair keeps
`DisableExternalCache on`, because both of its nodes are active and its design rests on each kernel holding the other's flows (R-SPLIT-7); whether
it shows the same echo was measured on the KVM bed (S1, 2026-12-13): it does not (below). Built in 2.1.91.

## Actions

- [x] The spec (R-HA-12, R-HA-9, R-HA-49, R-HA-36), conntrackd.conf and notify.sh with their goldens (2.1.91).
- [x] The bed (V21 12/12, V22 22/22), rig-1 phase S run 1696 (0 of 240008 failed), the failover suite run 1697 on rig-1 and rig-sa with irtt (all checks passed; manual failover: no iperf3 silence, voice gaps up to 0.3 s; kill -9 and reboot: voice gaps 8.9 s on rig-1 and 17 s on rig-sa, within the limits).
- [x] Split-ha: measure the echo on a split pair. Measured on the KVM bed's S1 instead of rig 1b: no rig has a split-ha harness yet, and a split
  takeover on rig nodes before the bed had shown the question at all risked a node. A minute of short HTTP connections (about 50 a second) from
  client ca through fw-a, its slice's holder: 2969 connections, 0 failed. fw-a made 2969 entries of its own and took **0** back through
  `external inject`; fw-b injected the 2969 (one-way, as R-SPLIT-7 intends). No echo, so split-ha keeps `DisableExternalCache on`. The checks
  `S1.echo-churn` and `S1.echo-no-echo` stay in S1; S1 29/29.
