---
id: Q-HA-45
title: "A failed tunnel-key pull stays a doctor defect after the backup holds every key: when does AL-HA-16 for keys clear?"
status: open
raised: 2026-12-05
decided:
decider: owner
blocks: []
spec: [ha.md R-HA-21, alerts.md R-ALERT-5, doctor.md R-DOC-12]
related: [Q-HA-8, Q-HA-12, Q-HA-38]
superseded_by:
kind:
---

# Q-HA-45: A failed tunnel-key pull stays a doctor defect after the backup holds every key: when does AL-HA-16 for keys clear?

Decision: Not decided.

## Question

bug_reports/report-100 (rig run 1260, sa-b): one automatic key pull failed while the primary was not reachable. `RecordSync(root, "keys", err)`
(`internal/api/tunnelkeys.go` PullTunnelKeys) stored it, and the doctor row `ha.sync keys` (`internal/ctl/doctor/doctor.go`, AL-HA-16) has shown a
defect ever since, so every doctor run exits 2. Yet the node holds every tunnel's key and forwards the site tunnels in both failovers.
R-HA-21 says the pull runs when the backup's API starts, when the primary asks, and on request, with no timer. Once the keys are in place nothing
asks again, so the failure record never gets replaced. R-ALERT-5 defines AL-HA-16 as "the last sync failed", which is still literally true. The
spec does not say when a stale failure stops being a defect.

## Options

- **A. The doctor asks for a pull** when the recorded last key pull failed (the "on request" path of R-HA-21, like the doctor's lease-names
  reconcile trigger of Q-DNS-6), then reports the fresh result. Cost: the doctor triggers a write (only keys the backup lacks; never an overwrite).
- **B. The doctor judges the present.** `ha.sync keys` is a defect only while a configured tunnel has no key on this node. Otherwise the old
  failure is a warning with its time, and AL-HA-16 for keys fires only in the defect case. Cost: AL-HA-16 for keys changes meaning from "the last
  pull failed" to "a key is missing and the last pull failed".
- **C. Both:** B's judgement, and A's retry when a key is missing.
- **D. A retry timer** for a failed pull (every few minutes until it succeeds). Cost: contradicts R-HA-21's "no timer".

## Recommendation

C. The doctor's verdict should describe the box as it is now, which is B. And when a key really is missing, the cheapest repair is the pull R-HA-21
already allows on request, which is A. D adds a timer the spec ruled out.

## Decision

Not decided.

## Actions

- [ ] Spec: R-HA-21 and R-ALERT-5 (and R-DOC-12) say when the keys row is a defect and what the doctor may trigger.
- [ ] Code with tests first: the doctor row and, for A or C, the pull on request.
- [ ] Close report-100 with the commit.
