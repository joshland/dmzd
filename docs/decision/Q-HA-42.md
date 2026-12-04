---
id: Q-HA-42
title: "Commit the conntrackd cache in parallel with the WAN pivot, not after it"
status: decided
raised: 2026-12-04
decided: 2026-12-04
decider: owner
blocks: []
spec: [docs/spec/ha.md]
related: [Q-HA-40]
superseded_by:
---

# Q-HA-42: Commit the conntrackd cache in parallel with the WAN pivot, not after it

Decision: Option B: conntrackd -c starts in the background before the WAN pivot and the MASTER step waits for it before the heal.

## Question

`notify.sh MASTER` runs `wan.sh MASTER` to the end and only then `conntrackd -c` (commit the external cache), `nat-heal`, `-f -R -B`. The comment says the pivot goes first "because it is what the outage is measured on". Inbound packets of established flows can arrive as soon as the WAN carries traffic (about 1 s in the field), before their entries are committed: the firewall sees them as new or invalid and drops them. The four field takeovers and the six on 2.1.1 reported inbound drops of that kind; the part that is benign (UDP is not synced, closing flows) and the part that is a real stall are not yet told apart (`tests/rig/tcpflows.py` measures it).

## Context

`wan.sh` can also wait up to 5 s in the pivot rate limit (R-HA-25 rule 8), which delays the commit by the same time. The commit itself takes milliseconds on a small cache.

## Options

- **A. Commit first, then the pivot.** The cache is in the kernel before the first packet. Costs the commit time (small, but unbounded with a large cache) on the outage.
- **B. Start `conntrackd -c` in the background, run `wan.sh`, wait for the commit, then `nat-heal` and the rest.** The commit is done by the time the WAN carries traffic and adds nothing to the outage. `nat-heal` still runs after both.
- **C. Leave the order; measure first with `tcpflows.py` on the next field run.**

## Recommendation

B, after one field capture with `tcpflows.py` shows that established TCP flows are dropped in the gap (otherwise C). B changes `usr__lib__dmz__ha__notify.sh` in the six HA goldens.

## Decision

Owner (2026-12-04), verbatim: "q-ha-42: B."

Taken as Option B without waiting for a `tcpflows.py` capture (the recommendation had made B conditional on one): the capture is still the way to measure the effect, and the step timeline of R-HA-48 shows the commit's own time. `notify.sh MASTER` starts `conntrackd -c` in the background before the WAN pivot, and waits for it before `nat-heal` and the rest (R-HA-49).

## Actions

- [x] Spec R-HA-49, the `notify.sh` template, the six goldens, `TestNotify_RHA49_CommitRunsBesideThePivot` (this commit).
- [ ] A rig or field check with `tcpflows.py` across a failover.
