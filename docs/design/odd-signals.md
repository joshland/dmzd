# Odd-signal detection and reporting through the MCP (future plan, not built)

Owner, 2026-11-11: "We should have 'odd signal' detection and reporting from the MCP - packaging and providing some responses to allow
refinement and debugging." It collects the real-world evidence the impact class (R-APPLY-57, Q-APPLY-12) and the readiness verdict
(R-HA-27) need to be hardened against.

An **odd signal** is something dmzd observed that its own model does not explain. It is not an alert (an alert says a known thing is wrong);
it says "this is unexpected, here is what was around it".

## Candidates (first set)

- a `NOT ready` verdict that appears with no change in the config or the peer (R-HA-27 reasons that come and go);
- a role change whose inferred cause is `vrrp` while the peer was reachable and nothing was applied (R-HA-29);
- an apply whose impact class (R-APPLY-57) was lower than what happened: a flow reset or role change after a `none` or `control-plane` plan;
- an apply that was rolled back, or confirmed late, more than once in a row;
- conntrackd failed-cache counts that grow; replication counts that stay at zero on a standby that has a peer;
- a handler the impact table does not know (it counted as `flows`);
- repeated sync failures of one kind with one cause; a peer seen on one path and not the other.

## Shape

- A detector is a small rule over the event log (Q-LOG-1) and the status facts: it emits a **signal** `{id, ts, node, rule, evidence[]}`.
  Evidence is the few event lines and status values around it, already redacted by the R-AI-2/3 rules; never a secret or a full config.
- Signals live in the same capped ring as events (a `sig` kind), so they cost nothing more to keep and ship to Loki the same way.
- MCP tools (read scope, no apply): `dmz_signals` (list, filtered by time, rule, node), `dmz_signal` (one signal with its evidence and the
  requirement ids it touches), and `dmz_signal_report` (packages signals, the version and a redacted state snapshot as one text a person
  can paste into a bug report, in the format of `bug_reports/README.md`).
- **Responses, for refinement.** An operator or an agent answers a signal through `dmz_signal_label`: `real` (a defect or a gap), `expected`
  (explain why) or `noise` (the rule is too sensitive). Labels are events too. A rule's labels give its hit rate, so a rule with mostly
  `noise` is tightened or retired, and a rule with `real` labels becomes an alert or a test (a rig check, a unit test, a spec requirement).
- **Debugging.** Each rule carries a short "what to look at next": the commands (`dmzctl ha history`, `ha status`, `doctor`), the spec ids and
  the rig block that covers it.

## Order

1. The event log (Q-LOG-1), peer events included.
2. The signal record and two detectors that need nothing else: readiness flapping, and role change without a cause.
3. The three MCP tools, then labels.
4. Rules from real runs: the rig's own logs and the first field cases decide what comes next.

## Open points

- Who may label (the MCP scope that reads may not write; a separate `label` scope is proposed).
- Rule configuration: built-in only at first, tuned by labels, not by config keys.
- Retention of labels beyond the ring (they are the valuable part; Loki is their home).
