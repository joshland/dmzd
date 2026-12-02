---
id: Q-RTG-6
title: "When `routing:` is dropped, does dmzd stop and disable bird.service and unlink /etc/bird.conf?"
status: decided
raised: 2026-12-02
decided:
decider: owner
blocks: [report-91]
spec: [docs/spec/bird.md, docs/spec/routing.md]
related: [Q-RTG-3, Q-RTG-5]
superseded_by:
---

# Q-RTG-6: When `routing:` is dropped, does dmzd stop and disable bird.service and unlink /etc/bird.conf?

Decision: Not decided.

## Question

With a native BIRD (`routing:` and no `bird:` block, R-RTG-11) dmzd installs the package, links `/etc/bird.conf` to `/etc/bird/dmz-bird.conf`, enables and starts
`bird.service`. When the document drops `routing:`, the files dmzd owns are removed (R-APPLY-41) but `bird.service` stays enabled and `/etc/bird.conf` keeps pointing at
the removed file, so the unit fails at the next boot (AL-BOOT-4; report-91, found on the Fedora rig, 2026-12-02). Should dmzd undo what it did?

## Context

R-BGP-2 says that without a `bird:` block `bird.service` "is left alone: it is never stopped or disabled by dmzd (BIRD may be the operator's for other reasons)", and R-BGP-5 says the
symlink and `.dmz-orig` are "not removed when bird is switched off". Both were written for the operator-owned case, before the native BIRD of Q-RTG-3 (R-RTG-11), which says only
that the files go. Every other feature stops and disables its unit when it is switched off (kea, knot, dnsdist, conntrackd, keepalived, chrony: `AddService(..., false, "stopped")`), and
suppression (R-CLI-68) treats bird as a unit dmzd manages. The two texts are not in conflict only if "dmzd never starts BIRD it does not own" and "dmzd owns it once it enabled it for the native
configuration" are both read in; the spec does not say that.

A signal that dmzd owns BIRD exists: `/etc/bird.conf` is a symlink to `/etc/bird/dmz-bird.conf` (the native main file) when the apply that dropped `routing:` starts.

## Options

- A: when `/etc/bird.conf` is a symlink to dmzd's native main file at the time `routing:` is dropped, the apply stops and disables `bird.service` and removes that symlink, restoring `/etc/bird.conf.dmz-orig` when it exists (recommended: undoes exactly what dmzd did; an operator's BIRD is never touched).
- B: only stop and disable `bird.service`, leave the link (the unit stays down; the dangling link is harmless until someone starts bird).
- C: as today (R-BGP-2 for every case): dmzd never stops BIRD; the admin is told by a warning in the apply output and by the doctor (a native-BIRD removal leaves a failing unit at boot).

## Recommendation

A. It is the same rule as for every other feature (the apply undoes what the document no longer asks for) limited to the case where dmzd made the unit its own. R-BGP-2 and R-BGP-5 then read "the operator's BIRD is never touched".

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-rtg-6: if dmzd owns it, if we stop using it, we must shut it off."

Option A: when dmzd owns bird.service (its native main file is linked at /etc/bird.conf) and `routing:` is dropped, the apply stops and disables the unit and removes the link (restoring /etc/bird.conf.dmz-orig when present); an operator's BIRD is never touched.

## Actions

- [x] Spec: R-BGP-2, R-BGP-5, R-RTG-11 say which case is whose.
- [x] Test first (TestBird_RBGP2_NativeBirdIsStoppedWhenRoutingIsDropped, TestBird_RBGP2_OperatorsBirdIsLeftAlone), then the render/apply change; report-91 closed.
