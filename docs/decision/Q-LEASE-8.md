---
id: Q-LEASE-8
title: "The witness's states, what the guard does without it, with it unreachable and faulted, and the rest of the lease contract"
status: decided
raised: 2026-12-01
decided: 2026-12-01
decider: owner
blocks: [R-SW-23, R-SW-26, R-SW-27, R-SW-28, R-SW-29, R-SW-30, R-SW-31, R-SW-33]
spec: [shared-wan-lease.md 11.14, ../contracts/ha-lease.md 9]
related: [Q-LEASE-1, Q-LEASE-3, Q-LEASE-6, Q-LEASE-7, Q-HA-9, R-SEC-47]
superseded_by:
---

# Q-LEASE-8: The witness's states, what the guard does without it, with it unreachable and faulted, and the rest of the lease contract

Decision: Absent keeps today's behaviour; unreachable (silent) blocks failover; faulted (up but cannot operate, or announcing its stop with a cause) reverts to it with AL-WIT-1; own key; startup mode.

## Question

Raised with the witness build (docs/dev/WITNESS-PLAN.md): until the standby's own grant exists, what stands in for it when the witness is down; and five points that change what the guard does with
the lease: (1) the interim stand-in, (2) the double-active hole (an active node that loses both witness and peer while the standby reaches the witness), (3) the severity of AL-WIT-2, (4) the key the witness uses,
(5) the witness failing to write its state.

## Options

As in the plan's section 4 and the first version of this record: for (1) the peer's heartbeat stands in (recommended B), build the peer grant first (A), or witness for takeover only (C); the others had a recommendation each.

## Recommendation

(1) B, (2) fence on a lost witness and peer, (3) critical, (4) refuse a derived key, use an independent one, (5) refuse to change holder or epoch when the state cannot be saved.

## Decision

Owner (2026-12-01), verbatim, in answer to the five questions:

1. "if we do not have the witness configured, we keep current behavior. With the unreachable witness, we block automatic failover. Open to suggestions."
2. "if we lose the witness and the peer, we assume we're dead and fence. There must be a force up mode."
3. "ok." (AL-WIT-2 critical, AL-WIT-1 warning)
4. "Separate witness key - treated like other cluster keys - shared between both nodes. (Depending upon best practices for this)."
5. "The witness operations should include [absent], [operational], [faulted]. In [faulted], with a witness configured, we alert and revert to current shared-ha failover behavior."

and on the wider contract: "consider what the ultimate contract is going to require. We could lose internal, external, and HA networks, we could have limited/failed witness itself. We should also watch for link failure itself. If the primary node has the witness lease, but the wan port loses connection, we need to failover... decide reasonable expressable logic for operating with a witness or without... prepare for the known expected failure modes in advance. Most of the time, we will either have the means of failover, or we will be blocked from automated failover operations. If dmzd receives a kill signal or shutdown signal, I hope that it transmits its death knell to the adjacent node... clearly expressed in alert management."

What the answers mean, as written into [ha-lease contract](../contracts/ha-lease.md) section 9 (a proposal the owner reviews before the guard is built):

- **Witness states** (answer 5, and the owner's clarifications): the witness has its own mode, *startup* (grants nothing new; 30 s and 2 confirmations; a restart does not fence a healthy holder), *established*, and *faulted*. A node sees *absent* (today's behaviour), *operational*, *starting* (blocked, no alert), *unreachable* (no answer: failover **blocked**, answer 1; AL-WIT-2 on the standby) and *faulted*.
- **Faulted is not unreachable** (owner, 2026-12-01: "a [faulted] witness is a witness which is up but cannot operate. (flapping, failed write, crashing, whatever)."). A node detects it from signed answers: the witness's own `mode: faulted` with a reason (failed state write, corrupt state, clock rejected, stuck in startup), a crash loop (the witness's boot id changing 3 times in 10 minutes), flapping (answered/silent or mode changes over a window), or an epoch regression. Faulted: AL-WIT-1, revert to today's shared-ha failover. This resolves the tension between answers 1 and 5 without a timer. **Open point, no rule proposed:** a witness that never answers stays *unreachable* and blocks failover for ever until the admin forces a takeover or removes the setting; an optional `faulted_after` could change that (default off).
- **Startup mode** (owner, 2026-12-01: "Maybe the witness starts in [startup] mode and needs 30 seconds or x confirmations to enter [established] mode?"): proposed 30 s and 2 confirmed signed probes per node heard, an accepted clock (a Pi has no RTC); renewals of the recorded holder are honoured throughout; adoption of the holder's epoch after lost state is a proposal the owner may refuse.
- **The witness's death knell** (owner, 2026-12-01: "Witness needs a way to notify the ha-group of its natural death. e.g. an intentional shutdown, if possible." and, refining it, "Since [Faulted] reverts nodes to non-witness behavior, this could be an acceptable message with a cause."): on SIGTERM the witness flushes its state and sends a signed **faulted notice with a cause** (`shutdown`, `shutdown-planned` for `dmzd-witness stop --maintenance`; the self-detected causes use the same `mode` and `cause` fields in every answer). One code path in the node: faulted with a cause, AL-WIT-1 with the cause in its text (info for a planned shutdown, warning otherwise; the earlier idea of AL-WIT-6 is dropped), revert to today's failover. A hello on the witness's start returns the nodes to *starting*, then *operational*. A captured notice works once, within 10 s, for the boot that sent it. Silence with no notice (a kill, a power cut) is still *unreachable* and blocks failover. **Risk stated:** a witness stopped shortly before a real failure leaves the pair on today's weaker behaviour; the alert says so.
- **Three open points answered** (owner, 2026-12-01, verbatim):
  1. A witness that never answers: "Configurable. A witness that disappears can either revert us to 'no witness' after a sustained wait, or just block. I have no idea what real circumstances are going to be useful here. I am probably already building too much complexity." One key only: `ha.witness_lease.on_unreachable: block | revert` (default `block`) and `revert_after` (default 10 min, only with `revert`); revert takes the faulted path with cause `unreachable-timeout`. The `faulted_after` idea is dropped.
  2. Sessions and epochs: "Witness keys probably should be used to create a session [what I think you mean by epoch]. Is that useful? does it give us extra information? Does an epoch naturally change over time or only on restart?" Answered in contract 9.15: the epoch is the fencing token and changes only when the holder changes (never with time, never on a witness restart); the boot id is the witness's session, new at every start; they carry different information; keys stay authentication only. Lost state: the witness stays in startup, adopts the highest epoch any authenticated node presents, never answers lower than a node has seen, and raises AL-WIT-4 when a node's epoch is higher; no reset op.
  3. Links: "Link loss is a serious problem, particularly WAN link. If we only lose a single link, we have a serious fault. If we lose more than 1 link, we're off the map. If we lose a single link, I think our first, best strategy will naturally be a failover." Link-health failover applies with and without a witness (contract 9.14, R-HA-41): one link down on the holder and the peer fit: fail over; two or more links down, or the peer not fit: stay, AL-HA-20 critical; damping and a 120 s hold-down against ping-pong. It changes today's shared-WAN behaviour; no rendered output is expected to change.
- **Startup numbers confirmed** (owner, 2026-12-01, verbatim): "startup numbers seem good to me. Long enough to measure, short enough to watch." The witness's startup is 30 s and 2 confirmed signed probes per node heard. Closed.
- **Placement** (owner: "Ideally, we'll be publishing the witness to raspberry pi or something like that."): a third failure domain, reachable from each node without the other node; a small package for arm64 and armhf (contract 9.11); the rig's sa-cli is a test placement.
- **The login message** (owner: "When in shared-ha mode, we should change the MOTD to include emergency takeover or shutoff commands."): R-CLI-97, contract 9.12.
- **Answer 2** supersedes the LAN-life fallback of R-SW-28 *when a witness is configured and not faulted*: a holder whose lease ended with witness and peer silent fences. In faulted and absent, today's lone-survivor rule applies. Force-up (contract 9.6) is `dmzctl ha takeover --force`, also on a fenced node, with an optional `--seize`.
- **Answer 3:** AL-WIT-2 critical, AL-WIT-1 warning (as built).
- **Answer 4:** an independent witness key, a common secret of the pair like the sync key and the pair CA (R-SEC-47), generated by bootstrap and `ha add`, carried to the secondary with the other common secrets, copied to the witness host by the admin, rotated with a double key on the witness (9.7). Not derived from the sync key. The built code, which uses the sync key, changes by slice k1.
- **The wider scope:** a lease holder whose WAN or LAN link fails must release and fail over if the peer is fit (9.2); a decision table of 19 failures with and without a witness (9.3); a stopping guard sends a death knell after it has fenced (9.5); an operator-visible `failover: allowed | blocked (reason)` line (9.4); a complete alert list (9.9). The owner's "Open to suggestions" (answer 1) is taken as the invitation to propose 9.1 to 9.10; a state-file write failure makes the witness refuse (the recommendation; the owner did not object).

## Actions

- [x] Contract section 9, this record, WITNESS-PLAN update (2026-12-01).
- [x] Owner confirmed the startup numbers; every point is answered. Nothing is open in this record.
- [ ] Slices k1, w1, w2, w3, c2, c3, l1, b1, f1, g1, m1, p1 of docs/dev/WITNESS-PLAN.md section 5; spec R-SW-23, R-SW-26 to R-SW-31 move with their tests.
