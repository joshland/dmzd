---
id: Q-LEASE-6
title: "With one witness, what happens to the lease while the witness is down?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: [R-SW-29]
spec: [formula:docs/spec/11-shared-wan.md R-SW-27 to R-SW-29, formula:docs/PLATFORM-ALERTING.md]
related: [Q-LEASE-1, Q-LEASE-2, Q-LEASE-5]
superseded_by:
---

# Q-LEASE-6: With one witness, what happens to the lease while the witness is down?

## Question

R-SW-29 says a node that cannot reach the witness cannot be or become active. With a single witness (Q-LEASE-5) that makes the witness a single point of failure: a witness that reboots or loses power takes the WAN down on a healthy pair. Which rule replaces it?

## Context

The owner's principles: the witness adds certainty, but the pair must run without one (Q-CORE-6), and only one witness is used (Q-LEASE-5). The text of R-SW-29
was written before either decision.

Three parties can vote: the active node, the standby and the witness. Any rule must keep two properties: no two active nodes (the lease's purpose), and no outage when one
party fails.

## Options

- **Majority of three.** The active node keeps its lease while **either** the standby **or** the witness grants it. The standby takes over only with a witness grant and a silent peer (its own promise expired, R-SW-26). Witness down, peer up: the pair runs the two-node lease (R-SW-27) and raises an alert. Witness down and peer silent: the no-witness rule R-SW-28 applies.
- **Witness required (as written).** Certain, but a witness outage is a WAN outage.
- **Witness only for takeover.** The active node ignores the witness for keeping its lease; the standby needs a witness grant to take over. Simpler, but a partitioned active node is never fenced by the witness.

## Recommendation

The majority of three. It never makes the witness a single point of failure, keeps the no-overlap guarantee while any two parties talk, and falls back to the documented two-node behaviour when the witness is gone. Witness loss is an alert (PLATFORM-ALERTING), not an outage.

## Decision

Owner (2026-10-27), verbatim: "Absolutely no failure on witness. We should make alerting easy, and ensure that wif we're using a witness we have that plummbing in place. We should warn that Failover is impossible if the witness fails. There should be admin controls to force failover on admin override."

The rule (R-SW-29, R-SW-33):

1. **A witness failure never takes the WAN down.** The active node keeps its lease while the standby **or** the witness grants it. When neither does, the active side of
   R-SW-28 applies (keep the WAN while the LAN shows life). The witness never fences a node by being absent.
2. **Automatic failover needs the witness.** With a witness configured, the standby becomes active by itself only with a witness grant, while the peer is silent on both
   paths and its own promise has ended (R-SW-26). While the witness is unreachable, automatic failover is impossible, and dmzd says so (AL-WIT-1, AL-WIT-2).
3. **A planned handover** between two nodes that hear each other needs no witness (R-SW-30).
4. **Admin override:** the admin can force the standby to take over without a witness grant (R-SW-33).
5. **The alerting plumbing is required with a witness.** A configuration with a witness and no push channel is refused by the plan, and `dmzctl alerts test` proves the
   channel from each node (PLATFORM-ALERTING D-4).

Consequence for the shared WAN: the standby has no internet route of its own (11.13), so on its own it cannot push "failover impossible" when the active node is dead.
D-4 therefore needs a channel each node can reach without the WAN (a webhook or mail relay on the LAN), or the standby's own internet route, which moves from "next after
parity" (Q-LEASE-4) to part of the lease work.

Owner (2026-10-27), verbatim: "we want to give the admin enough rope to blow their legs off."

The alerting plumbing is **not** a hard requirement: a witness without a push channel is a loud warning in the plan and a standing alert (AL-HA-13), never a refusal. In general the admin can override dmzd's safety rules with an explicit flag or setting; dmzd warns, records the override, and does what it is told.

## Actions

- [x] Spec R-SW-29 (e) and PLATFORM-ALERTING D-4: warning, not refusal (2026-10-27)
- [ ] dmzd: `dmzctl ha takeover --force` with its guards and confirmation
- [ ] dmzd: the standby's own internet route, or a LAN-reachable alert channel, for witness setups (Q-HA-4)
- [ ] Rig: phase W scenarios: witness off (no WAN change, alerts on both nodes); witness off then active killed (standby stays dark, alert, forced takeover works)
