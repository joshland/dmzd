# Intermittent failures

Failures seen once or rarely that the owner treats as **fixed until they are seen again**. An entry is not a defect report: it records what was seen, the evidence, and what to capture if it comes back. When one recurs, add a dated row to its entry, raise a bug report (`bug_reports/`) and re-open the decision record.

## I-1: hostb's conntrack entry for a barrier flow disappears (phase W, shared-WAN)

- **Status:** treated as fixed by the owner (2026-11-13: "log the conntrack problem in an intermittent log - we treat it as 'fixed' until we see it again"). Not seen since 2026-10-28.
- **Seen:** 2026-10-28, rig runs 124 to 144, scenario SW12. hostb's barrier reply from the coordinator was dropped by `drop_log` because the conntrack entry of the connection (cliw:7788) was gone; the client timed out after 315 s and the other nodes waited 300 s. Evidence in short: `conntrack -E` on hostb showed a burst of `[DESTROY] ... [USERSPACE]` events (316) for old TIME_WAIT flows to the coordinator about 0.1 s after the `sw11-settle` barrier, after an `ENOBUFS` warning; `conntrack -L` then lacked the barrier connection, `nf_conntrack_tcp_loose` is 1 so the reply created a NEW entry that the shared-WAN input chain does not accept. Candidates for the deleter: `conntrackd` handling the resync after the HA link came back in SW11 (strongest), `conntrackd -t` from `notify.sh`, or the harness. Ruled out: rendering (byte-identical to the formula's), the guard (no flush), dmzd's apply (only `conntrack -D` in the dhcpcd hook, on an address change), the network, the coordinator. It failed in 7 of 11 W runs before a conntrack listener was added and in 1 of 5 after, which fits a race. The decision record is [Q-RIG-3](../decision/Q-RIG-3.md) (closed).
- **Cause:** never found. Some userspace process deleted the entry; the kprobe on the conntrack delete (step W1 of the closed Q-RIG-3) was never added.
- **Since then:** phase W passed in run 197 (build `d5f0dba`) and run 234 (build `6876290`, 319 checks, 0 failures), both on rig-sa. Two clean runs do not prove an intermittent fault gone.
- **If it comes back:** note the run, node and barrier here; capture `conntrack -L` and `conntrack -E` on the node and a kprobe on `nf_ct_delete` with the caller's name (W1), and check whether the deleter is dmzd (`dmz-ha`, conntrackd flush, R-HA-14).

| Date | Run | Node | Note |
|---|---|---|---|
| 2026-10-28 | 124 to 144 | hostb | first seen, several runs |
