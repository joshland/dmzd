---
id: Q-CLI-12
title: "dmzctl bootstrap: what does it cover?"
status: decided
raised: 2026-10-31
decided: 2026-10-31
decider: owner
blocks: []
spec: [dmzd:docs/install/BOOTSTRAP.md, formula:docs/spec/10-ha.md R-HA-8]
related: [Q-CLI-13, Q-HA-6]
superseded_by:
---

# Q-CLI-12: dmzctl bootstrap: what does it cover?

## Question

The owner asked for "a simple bootstrap script: `dmzctl bootstrap`; keys: idempotence, repeatability and safety", with documents on establishing communication
between HA nodes and on key rotation. `dmzctl host check|adopt|takeover|confirm` already takes a base Arch install to dmzd managing its interfaces. What goes
into `bootstrap` on top of it?

## Context

What the box needs before the first apply of an HA pair is not in `host`: the VRRP secret (R-HA-8: a root-only file, 1 to 8 characters, the same on both nodes), the
tunnel keys both nodes must share when a VPN is configured (the apply makes them on a node that has none, so a secondary that applied first holds a different key), and
the HA sync key of a shared WAN. Today these are copied by hand (the apply's error messages say how).

## Options

- **Node + HA pair**: one node (check, adopt, validate, local secrets, takeover) and the pair: the primary prints a short pairing token, `bootstrap --join TOKEN` on the
  secondary brings the secret and keys over and verifies the link. Every step skips if done; every change is backed up first.
- **Single node only**: the same without the pair; HA stays manual and gets documents only.
- **HA link only**: no host or network changes; only secrets, keys and the link check.

## Recommendation

Node + HA pair.

## Decision

Owner (2026-10-31), verbatim: "Node + HA pair (Recommended): One node: run check, adopt and takeover as needed, create /etc/dmz/ha.secret and the WireGuard keys if
missing. HA: bootstrap the primary, print a short pairing token, and `bootstrap --join <token>` on the secondary copies the secret and keys over a verified link and
checks the HA link and VRRP. Every step skips if already done, and each change is backed up first."

`dmzctl bootstrap` is added to the dmzctl command list, on top of `dmzctl host` (docs/install/BOOTSTRAP.md). The tunnel keys are made by the first apply on the primary
(R-APPLY-35), not by bootstrap, which only carries them to the secondary before the secondary's first apply.

## Actions

- [x] `internal/ctl/bootstrap`, wired into dmzctl
- [x] docs/install/BOOTSTRAP.md, docs/install/HA-SETUP.md, docs/admin/KEY-ROTATION.md
- [ ] a rig phase that bootstraps a clean pair (not part of this task)
