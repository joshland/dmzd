---
id: Q-CFG-14
title: "May `dmzctl addr` change node.yml on a box with the two files?"
status: decided
raised: 2026-12-05
decided: 2026-12-06
decider: owner
blocks: [R-CFG-60]
spec: [docs/spec/config.md R-CFG-60, docs/spec/cli.md (addr)]
related: [Q-CFG-11, Q-CFG-12, Q-CFG-13]
superseded_by:
kind: spec
---

# Q-CFG-14: May `dmzctl addr` change node.yml on a box with the two files?

Decision: A, `dmzctl addr` gets the node permission (owner, 2026-12-06: "q-cfg-14: option a").

## Question

Rig run 1282 (phase A, blocks F7 and F9, 2.1.21): `dmzctl addr add wan 10.77.5.166/24` and `dmzctl addr add lan 192.168.18.1/24` are refused on a split box:
"cannot write /etc/dmz/dmzd.yml: this write changes node.yml (the node's own keys), which only the takeover, `dmzctl edit node` and `dmzctl upgrade`
write". A node's WAN and LAN addresses are node keys, and R-CFG-60 gives the node permission only to the takeover, `edit node`, `upgrade`, `ha convert`,
`ha add`, `ha peer setup` (and a restore). So since 2.1.10 the address commands work only on a one-file box; every split box must use `dmzctl edit node`.
The refusal follows the spec; whether the spec meant to shut out `addr` is the question.

## Options

- **A. `dmzctl addr` gets the node permission.** It is an admin's deliberate edit of this node's addresses, applied through the daemon with its rollback
  window (R-APPLY-49), so the reason R-CFG-60 keeps an apply, a sync and an edit of dmzd.yml out of node.yml (a shared change must never rewrite the node's
  identities) does not apply. Cost: one more writer of node.yml.
- **B. Keep the refusal** and make its message name the way: `dmzctl edit node` (and the address to add). `addr list` keeps working.
- **C. A**, and the same for any other command whose only effect is a node key (to be listed while building it).

## Recommendation

A (or C once the list is known): the commands are the admin's own, local and protected by the rollback; B turns a one-line command into an editor
session for a routine change.

## Decision

Owner, 2026-12-06: "q-cfg-14: option a". Built in 2.1.29: `addr add|rm` write node.yml; through the daemon node.yml is written at the confirm (a rollback leaves it), and only root on the box may ask for it.

## Actions

- [x] Amend R-CFG-60 (and the `addr` requirement) to the choice.
- [x] Code and a test (`dmzctl addr add wan` on a split box: written to node.yml, or refused with the named way).
- [x] Rig phase A F7/F9 to the choice (run 1316 on 2.1.29: 139/139, F7, F8 and F9 pass).
