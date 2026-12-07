---
id: Q-HA-47
title: "Failover time: the conntrackd commit on a VIP pair, and the FAULT detour when the peer dies"
status: decided
raised: 2026-12-06
decided: 2026-12-06
decider: owner
blocks: []
spec: [docs/spec/ha.md R-HA-14 R-HA-49, docs/spec/ha-elector.md]
related: [Q-HA-42, Q-HA-43]
superseded_by:
kind:
---

# Q-HA-47: Failover time: the conntrackd commit on a VIP pair, and the FAULT detour when the peer dies

Decision: 1B (no external cache; entries kept in the kernel) and 2B (promote at once on a dead peer), 2B optional in dmzd.yml, not written by default.

## Question

Rig run 1274 (2.1.20, irtt UDP streams through both pairs; docs/dev/summaries/2026-12-06-0030.md) split the failover outage into its steps. Two steps
are design choices, not implementation cost, so Q-HA-43 (in-process, compiled) does not settle them:

1. **vip-ha, manual failover, about 1.4 s:** 1.26 s of the 1.34 s notify MASTER is `conntrackd -c`, the commit of the external cache into the kernel.
   On a VIP pair there is no WAN pivot for the commit to overlap (R-HA-49 runs it beside the pivot), and an established flow needs its committed entry,
   so the commit is the outage.
2. **violent failover (kill -9, forced reboot), about 9 s (vip-ha) and 12 s (shared-ha):** about 2 s to see the HA link down, then about 3 s in FAULT
   ("ha link down, peer alive on lan": the dying peer still answers the LAN probe), then about 4 s of keepalived's fresh master-down timer after BACKUP,
   although the guard already knows the peer is gone.

## Options

Part 1, the commit:

- **1A: keep** the external cache and the commit (R-HA-14 as built). About 1.3 s on a pair with a few hundred flows, growing with the table.
- **1B: no external cache** (`DisableExternalCache on`): the backup's conntrackd writes the peer's entries straight into its own kernel table as they
  arrive, so a takeover has nothing to commit. Cost: the backup's kernel table holds the peer's flows all the time (more CPU on the backup); nat-heal
  (R-NAT-9) and the report-81 role step, which are written around the commit, have to be re-checked on the bed (V21, V22) and the rig.
- **1C: commit in the background** on a VIP pair too: notify MASTER returns at once and the heal waits for the commit, as on a shared-WAN pair. The
  outage does not shrink for established flows (they still need the entry), only the notify ends sooner. Listed to be complete; not recommended.

Part 2, the FAULT detour:

- **2A: keep:** "peer alive on the LAN" holds the node in FAULT until the LAN probe stops answering (split-brain protection).
- **2B: a guard that has declared the peer dead promotes at once:** leaving FAULT because the peer is gone, the guard tells the elector to take MASTER
  without a fresh master-down timer (in-process with the keepalive-dmzd elector, Q-HA-43; with keepalived, a priority change on the track file).
  Saves about 4 s. Cost: the split-brain protection then rests on the guard's evidence alone (the LAN probe and the HA link).
- **2C: shorter LAN evidence:** count the peer alive on the LAN only while its probe answers within a shorter window (for example 1 s, today about 3 s).
  Saves up to 2 s; a busy but healthy peer is then more often taken for dead.

## Recommendation

1B and 2B, each proven first on the KVM bed (V21, V22 and a kill -9 scenario) and then on rig-1 and rig-sa with the irtt streams, before any field unit
gets it. Together they should bring a manual vip-ha failover under 0.3 s and a violent one to about 3 s.

## Decision

Owner (2026-12-06), verbatim: "q-ha-47: 1B. I think that we should keep them in memory, assuming that doesn't create the failed NAT problem that we had
with shared-ha passive node - 2B - we could make it configurable though.  Optionally configurable."

And: "HA timing entries belong in dmzd.yaml, but we should not supply them.  Put an example in snippets if people really want to tinker with them."

What it means:

- **1B:** conntrackd runs with `DisableExternalCache on`: the standby writes the peer's entries into its own kernel table as they arrive, and the
  MASTER step has nothing to commit. The owner's condition is part of the proof: on a shared-WAN pair the passive node must hold no LAN entry without
  NAT before or after a takeover (the report-84 / nat-heal failure), on the bed (V21, V22) and on rig-sa.
- **2B:** the guard that has declared the peer dead promotes at once. It is a setting in dmzd.yml, off the file by default (the default is 2B); an
  example goes in docs/snippets/.
- **Finding (2026-12-06):** keepalived 2.4 has no input that skips its master-down timer when an instance leaves FAULT: the immediate MASTER at
  priority 255 applies only to the start-up state of an address owner, and a tracked priority is capped at 254. 2B is therefore built with the
  in-process elector (Q-HA-43, internal/ha/elector, not wired yet), not on keepalived.

## Correction (2026-12-06, after the decision)

The question's part 1 misread the step marks. With R-HA-49 the `commit` mark is taken after the background commit is waited for, and the large gaps
are between `commit` and `conntrackd`: `nat-heal`, then `conntrackd -f`, `-R`, `-B`. conntrackd's own log line `commit has taken N seconds` shows the
commit itself: the slowest of every rig takeover on 2026-12-05/06 took 0.036 s (rig-sa: 133 entries in 0.0018 s). The 1.3 s on rig-1 and the 3 to 15 s
on rig-sa are the heal and the cache steps (the 15 s sa-b step of 20:51:19Z: the heal line is logged at 20:51:34, beside a second heal started by
dhcpcd). So 1B removes almost no outage. On the KVM bed (V21, V22 on 2.1.43) it works: the idle flow survives a failover, a UDP flow keeps its source
port, no entry without NAT is left, and an idle flow also survives a conntrackd restart on the standby (report-81's failure no longer exists); the
checks that read the external cache fail as expected. Not pushed: put back to the owner with the correction.

Owner (2026-12-06), on the correction: keep 1B and prove it on the rigs ("Keep 1B, prove on rigs"); for the outage, "Measure, then decide": a
timing mark between the heal and the cache steps, the failover suite, then a split with a proposal.

## Actions

- [ ] Measure: a `tm heal` mark in notify.sh and the heal's own split in its journal line (2.1.45); the failover suite; the split and a proposal.
- [ ] 1B: the spec (R-HA-14, R-HA-49, R-HA-36 readiness), conntrackd.conf and notify.sh, the bed (V21, V22, the passive node's NAT check), rig-1 and rig-sa with irtt.
- [ ] 2B: with the elector (Q-HA-43); the dmzd.yml setting and its snippet then.
- [ ] Both: the spec (R-HA-14, R-HA-49, the elector section), a bed scenario, the rig check with irtt, and the timing table in
  docs/dev/FAILOVER-WHITEPAPER.md updated.
