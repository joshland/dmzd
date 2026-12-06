---
id: Q-HA-18
title: "One HA authority: does the guard decide for every component in both HA modes?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [A-2, F-3 (docs/dev/REMEDIATION_PLAN.md), R-HA-25]
spec: [ha.md, shared-wan.md, shared-wan-lease.md]
related: [Q-CORE-4, Q-HA-14, Q-HA-16, Q-HA-9]
superseded_by:
---

# Q-HA-18: One HA authority: does the guard decide for every component in both HA modes?

## Question

A pair today has several components that each decide for themselves whether the peer is alive. Should one component, the guard, decide for all of them in both
VIP-HA and shared-WAN HA (review item A-2)? Q-HA-14 (overlay failure) and Q-HA-16 (flapping) are shaped by the answer.

## Context

- **VIP-HA:** keepalived (VRRP) decides, and its notify shell writes the state.
- **Shared-WAN:** the guard (`dmz-ha-guard`, from `internal/haguardd` and `internal/ha`) decides as well.
- **Kea hot standby** decides "partner down" on its own (docs/dev/design/overlay-dependencies.md item 3).
- **conntrackd** has its own view.
- **Seven tmpfs flag files** (`ha.state`, `ha.maint`, `ha.hold`, `ha.guard`, `ha.garp`, `ha.pivot`, `ha.ack`) are written by the notify shell, the guard and
  the apply. dnsnames reads them through inotify.
- **No flap memory:** none of these components remembers a flap (Q-HA-16); `ha/flaps.go` covers only takeback.
- Built per component, Q-HA-14 and Q-HA-16 have to be solved once for each view and each mode.
- Q-CORE-4 said "`dmzd` absorbs the HA guard". The guard is still a separate process, and the review recommends keeping it separate: it is
  fencing-critical and should not restart when the API daemon is upgraded or crashes.

## Options

- A. **The guard is the single authority, in both modes, as a separate small process.**
  - Its inputs are per path (heartbeat paths, the WAN link, the HA link, the overlay), with flap damping at the inputs (Q-HA-16).
  - It publishes one verdict. keepalived follows it (`track_file`/priority), and so do Kea (maintenance and partner-down commands), conntrackd and BIRD.
  - One published state and a socket API replace the flag files.
  - Q-CORE-4's "dmzd absorbs the guard" is reversed for the guard alone.
  - This is the path to docs/old-docs/design/future-dmzd-keepalive.md.
  - Cost: 2–3 weeks, rig in both modes.
- B. **Keep the split.** Build Q-HA-14 and Q-HA-16 in each component (keepalived scripts, the guard, Kea settings). Smaller steps; the views can still
  disagree.
- C. **A in dmzd's process** (as Q-CORE-4 said): one process fewer, but a dmzd restart or upgrade interrupts the HA decision.

## Recommendation

A. Four liveness views that can disagree is where split-brain comes from. One verdict lets flap damping, overlay failure and the lease (R-SW-23..33) be built
once. A separate process keeps the fencing decision alive through a dmzd upgrade.

## Decision

Owner (2026-11-10), verbatim: "Q-ha-18: option a"

The guard is the single HA authority in both modes (VIP-HA and shared-WAN), as its own small process. Its inputs are per path, with flap damping at the inputs (Q-HA-16). It publishes one verdict, and keepalived (`track_file`/priority), Kea (maintenance and partner-down), conntrackd and BIRD follow it. One published state and a socket API replace the tmpfs flag files. This reverses Q-CORE-4's "`dmzd` absorbs the HA guard" for the guard alone: the guard stays out of dmzd's process so that a dmzd restart or upgrade does not interrupt the HA decision. Q-HA-14 and Q-HA-16 are answered inside the guard. Work item A-2 in docs/dev/REMEDIATION_PLAN.md.

## Actions

- [x] The owner picks (option A, 2026-11-10).
- [x] Q-CORE-4 annotated: the guard part reversed, citing this id. (decision audit 2026-12-05)
- [ ] Contracts ha-state and ha-guard rewritten for the single verdict; ha.md and shared-wan.md requirements.
- [ ] Built behind a mode switch, rig in both modes, then the old path removed.
