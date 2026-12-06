---
id: Q-HA-45
title: "A failed tunnel-key pull stays a doctor defect after the backup holds every key: when does AL-HA-16 for keys clear?"
status: decided
raised: 2026-12-05
decided: 2026-12-05
decider: owner
blocks: []
spec: [ha.md R-HA-21, alerts.md R-ALERT-5, doctor.md R-DOC-12]
related: [Q-HA-8, Q-HA-12, Q-HA-38]
superseded_by:
kind:
---

# Q-HA-45: A failed tunnel-key pull stays a doctor defect after the backup holds every key: when does AL-HA-16 for keys clear?

Decision: B, and R-HA-21's no-timer rule is lifted: the doctor judges the present, and a failed key pull retries with backoff until it succeeds.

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

Owner (2026-12-05), verbatim: "q-ha-45: let's re-evaluate the "no timer"  what is that rule and what does it govern?" and then "q-ha-45: lift the no timer.  Timers should be used when appropriate.  In this case, option B is probably the correct option."

The "no timer" was an implementation choice of 2026-11-08 (Q-HA-8's "Implementation choices ... open to the owner's change"), never an owner decision; it governed only the backup's tunnel-key pull. Now:

- **B:** `ha.sync keys` in the doctor, and AL-HA-16 for keys in the engine, are a defect only while a configured tunnel has no private key on this node; otherwise the failure is a warning with its time.
- **The timer:** while the last key pull on record failed, the backup retries it after 30 s, doubling up to 10 minutes, until one succeeds; while it succeeded nothing calls the peer.

## Actions

- [x] Spec: R-HA-21 (the retry), R-ALERT-5 and the alert catalogue (when it is a defect), the peer-sync contract.
- [x] Code with tests first: `RunKeyPulls` (the start pull and the retry), `MissingTunnelKeys`, the engine's filter, the doctor row (2.1.20).
- [x] report-100 closed with the commit.
- [ ] Rig: a backup started while the primary is away takes the keys once the primary answers, and its doctor turns green. (Partial, run 1337 on 2.1.36: sa-b's doctor is green after both failovers, which report-100 kept red; the start-while-away case itself has not run.)
