---
id: Q-LEASE-8
title: "Until the standby grants leases, what stands in for the standby's grant when the witness is down?"
status: open
raised: 2026-12-01
decided:
decider: owner
blocks: [R-SW-27, R-SW-29]
spec: [shared-wan-lease.md 11.14]
related: [Q-LEASE-1, Q-LEASE-3, Q-LEASE-6, Q-LEASE-7]
superseded_by:
---

# Q-LEASE-8: Until the standby grants leases, what stands in for the standby's grant when the witness is down?

Decision: Not decided. Recommended B: a peer heard on a native path counts as the standby's grant until peer grants are built; the active keeps the WAN while it holds the witness lease or the peer or the LAN lives.

## Question

Q-LEASE-6 rule 1 says the active node keeps its lease while the standby **or** the witness grants it, and falls back to R-SW-28 (LAN life) when neither does. The witness is being built first
(owner, 2026-12-01: "let's build the witness"); the standby's signed lease grant (R-SW-24, R-SW-27: renewal and grant datagrams between the two nodes) is a second, larger piece of
the lease work and is not part of that build. What does the active node use as "the standby grants" meanwhile?

## Context

Without a standby grant the active node has three signals when the witness is silent: the peer's heartbeat on a native path (R-SW-36, built), the LAN-life detector of R-SW-28 (not built), and nothing else.
A refused renewal from a reachable witness is different: the witness says another node holds the lease, and the node fences at once (R-SW-23).

## Options

- A. Build the peer grant before the witness is wired into the guard. Exact to the text; delays the witness by a whole transport slice.
- B. Interim: a peer heartbeat on any native path counts as the standby's grant (a standby that heartbeats is alive and not partitioned from us); with no peer and no witness lease the R-SW-28 LAN-life rule decides. The peer grant replaces the stand-in when built. Same observable behaviour as Q-LEASE-6 for the witness-down cases; weaker only in that a standby that heartbeats but will not grant is not noticed.
- C. Ship the witness only for takeover (the third option of Q-LEASE-6), rejected there.

## Recommendation

B. It keeps rule 1 (a witness failure never takes the WAN down), costs no new wire format, and is replaced, not extended, when R-SW-24 is built.

## Decision

Not decided.

## Actions

- [ ] Spec R-SW-27 and R-SW-29 name the interim rule; `internal/lease` implements it (docs/dev/WITNESS-PLAN.md slice a).
