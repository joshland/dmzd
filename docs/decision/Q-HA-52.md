---
id: Q-HA-52
title: "keepalive-dmzd writes its epoch to disk before it takes the VIPs: a hung disk stops every takeover. Where does the epoch live?"
status: open
raised: 2026-12-11
decided:
decider: owner
blocks: [R-ELECT-9, R-ELECT-19]
spec: [docs/spec/ha-elector.md]
related: [Q-HA-39, Q-HA-43]
superseded_by:
kind:
---

# Q-HA-52: keepalive-dmzd writes its epoch to disk before it takes the VIPs: a hung disk stops every takeover. Where does the epoch live?

Decision: Not decided.

## Question

R-ELECT-9 and R-ELECT-19 have the elector persist its epoch to `/var/lib/dmz/ha/epoch` before it adds the VIPs, so that a node that crashes
and comes back never reuses an epoch (S2 of docs/dev/ELECTOR-TORTURE.md). The owner asked (2026-12-10): "If we lose disk, can we still
successfully failover?" With the write on the critical path, no: should the epoch stay on disk, and if not, where?

## Context

- **The lab** (tests/elector/lab.py, 2026-12-10). `disk-hang`: the backup's epoch write never returns (a hung disk), the master is killed:
  **the backup never takes over**, and nobody holds the VIPs for the rest of the run. `disk-ro`: the write fails: the takeover goes ahead,
  the failure is not reported, and the epoch is not durable.
- **keepalived** has no file on its takeover path at all (docs/dev/KEEPALIVED-REVIEW.md); its weakness under a dead disk is only its notify
  script and anything that is paged out.
- **What the epoch is for.** A stale MASTER (frozen, partitioned) yields to the node that took over because that node's epoch is higher
  (S4). The persisted copy only matters when a node restarts and must not come back with an epoch at or below one it already used.
- **Where else an epoch is known.** Every advert carries the sender's epoch, and a starting node listens for a full startup grace (three
  dead intervals) before it may take MASTER, so a restarted node normally learns the pair's current epoch from its peer before it acts.
  The disk copy matters only when every node restarts at once, or the restarted node hears nobody.

## Options

- **A. Keep the disk write first, bounded.** The write gets a deadline (e.g. 200 ms); past it, the takeover goes ahead on the epoch in
  memory, and an alert says the epoch is not durable. A hung disk costs 200 ms of takeover, not the takeover.
- **B. The epoch from the peers and the clock, the disk as a hint.** The epoch a node uses is above every epoch it has seen and above a floor
  taken from the wall clock (seconds since 2026, so a cold start of both nodes still moves forward); the file is written off the critical
  path when it can be, and read at start as one more floor. No takeover waits on the disk.
- **C. A, with the disk as an input.** As A, and a state disk that fails or hangs makes the node report it (alert) and, on the MASTER,
  yield like a maintenance switch, so a node that cannot write its state does not keep the role. Cost: a takeover caused by a disk alone.
- **D. Leave it** (the write first, unbounded): a hung disk on the backup is a lost pair.

## Recommendation

B. The epoch's job is ordering between live nodes, which the adverts already carry; the clock floor covers the cold start of both, the one
case the file was for, without a dependency on the disk. Plus the alert of A when the hint cannot be written.

## Decision

Not decided.

## Actions

- [ ] The owner's choice; then R-ELECT-9 and R-ELECT-19 change, the simulator's S2 is restated for it, and the lab's disk-hang and disk-ro
  scenarios become checks.
