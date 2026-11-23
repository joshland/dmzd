---
id: Q-CLI-14
title: "dmzctl doctor: a baseline health check of the HA behaviour, with alerts"
status: decided
raised: 2026-11-02
decided: 2026-11-02
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md, formula:docs/spec/10-ha.md]
related: [Q-HA-8, Q-CLI-10]
superseded_by:
---

# Q-CLI-14: dmzctl doctor: a baseline health check of the HA behaviour, with alerts

## Question

Is there one command that runs the baseline checks of a node and its HA pair and tells the administrator about defects, and what happens when it finds a problem?

## Context

Today the checks are spread out: `dmzctl status` shows the node, `dmzctl ha status` the HA state, `dmzctl vpn` the tunnels, and the alert engine (`internal/alerts`)
fires conditions as they happen. Nothing gives the operator one answer to "is this pair healthy, and what is wrong". The same question came up after the key sync
discussion (Q-HA-8): when the two nodes hold different keys for one tunnel, that is a state an operator must look at.

## Options

- A: `dmzctl doctor` is read-only. It runs every baseline check, prints each finding, and exits with the alert exit codes (the former alerting design). Problems raise the same
  alerts the alert engine uses. It fixes nothing.
- B: `dmzctl doctor --fix` also repairs what it can (re-copies keys, restarts units).
- C: nothing new: the operator reads `status` and `ha status` and works it out.

## Recommendation

A. A check that also repairs is a second apply path, and a key mismatch cannot be repaired safely without knowing why the keys differ.

## Decision

Owner (2026-11-02), verbatim: "We should have a dmzctl doctor which covers HA behavior, running all of the baseline checks and telling the admin about defects. We should
alert if there are problems. IF we have different keys for the tunnels, the admin probably needs to manually fix that, since it may be the results of malfeasance or DR."

So: option A. `dmzctl doctor` covers the HA behaviour, runs the baseline checks, reports defects to the administrator, and raises an alert for each problem. A key that
differs between the HA nodes is never repaired automatically: the administrator fixes it by hand, because the difference may come from tampering or a disaster recovery.

## Implementation choices (dmzd's design, not decided by the owner)

- **Exit codes:** 0 when everything passes, 1 for warnings only, 2 for any defect, as the former alerting design defines for `dmzctl alerts`. Severities (owner, 2026-11-02): AL-HA-11 and AL-WG-3 are warnings; AL-WG-1 and AL-WG-2 are defects.
- **Checks (baseline):** the config validates; the plan matches the applied state (no drift); each unit the plan owns is running; the HA guard is in a healthy phase and the
  VRRP state is what the role expects; the HA link and the LAN heartbeat are up; conntrackd is syncing; the HA secret, sync key and tunnel keys exist with mode 0600 and
  root-owned; the tunnel public keys match between the two nodes (a digest compare over the pinned overlay, Q-HA-8); no alert is firing.
- **Key mismatch:** raises AL-HA-11 (already in the catalogue: "a tunnel key or secret differs between the nodes") as a defect, names the tunnel and both digests, and
  prints the manual steps. It does not change either key.
- **Alerts:** each finding maps to an alert id from the catalogue; a finding that has no id yet gets a new one in the alert catalogue (noted, not invented silently).
- **Read-only:** `doctor` never writes to `/etc`, never applies, never restarts.

## Actions

- [x] `dmzctl doctor` (internal/ctl/doctor, 1.14.0): the checks above, table-driven tests (doctor_test.go), read-only.
- [x] Conditions use the existing alert ids (AL-HA-2, AL-HA-11, AL-HA-20). The rules in internal/alerts/rules.go run inside dmzd on metrics snapshots, so doctor makes its own checks with the same ids rather than reusing those functions.
- [x] AL-HA-11 for a key digest mismatch, with the manual steps in its text. The peer serves public-key digests at GET /v1/keys/public (scope read).
- [x] Raised inside dmzd's alert engine as well (1.14.2): the key rule (internal/api/keys.go) feeds the same conditions (internal/alerts/keys.go) to the engine, so they appear in `dmzctl alerts`, `dmz_alert_firing` and the journal.
- [x] Key-file findings have ids: AL-WG-1 (private key missing), AL-WG-2 (private key mode), AL-WG-3 (public key missing). Catalogue text in docs/admin/ALERT-CATALOGUE.md; the formula's copy of the alert list is not updated (docs/admin/ALERT-CATALOGUE.md is the catalogue of record since A-6).
- [ ] Rig: the mesh suite (tests/rig/mesh.py) runs `doctor` on every node before and after the failover and expects exit 0; a deliberately different key expects exit 2.
- [x] Docs: docs/install/HA-SETUP.md, section "Checking the pair: dmzctl doctor".
