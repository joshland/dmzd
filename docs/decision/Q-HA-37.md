---
id: Q-HA-37
title: "When `ha add` fails after the second box's takeover, stop the second box first (instead of leaving it to its window)"
status: decided
raised: 2026-11-29
decided: 2026-11-29
decider: owner
blocks: [report-73]
spec: [docs/spec/cli.md]
related: [Q-HA-32, Q-CLI-13, Q-ALERT-4]
superseded_by:
---

# Q-HA-37: Stop the second box first when `ha add` fails

## Question

R-CLI-80 says that a failure after the first node's apply reverts the first node at once and "never confirms the second box, whose takeover window rolls
it back". In report-73 that window was the outage. Should `ha add` stop the second box first, before it reverts the first node?

## Context

- report-73 (field, 2.0.27). The pairing failed, and the first node reverted to standalone and removed its HA address. The second box was a fully
  applied, unconfirmed secondary with keepalived running. It heard no peer, became MASTER, and took the LAN gateway address (the first node's own
  standalone address) and the shared WAN, which got the same public address. The site lost the internet, the provider blocked the uplink, and the owner
  had to shut the second box down by hand.
- R-CLI-80's own reason for its finish order is that a secondary beside a primary that went back to standalone would raise the LAN address twice. An
  unconfirmed secondary inside its window does the same.
- At the moment of the failure, the session to the second box over the HA cable is still up: `ha add` used it a second earlier.

## Options

- A. Keep R-CLI-80: the second box rolls back at the end of its window (up to 20 minutes of a duplicate LAN gateway and WAN address).
- B. **On a failure after the second box's takeover, `ha add` first stops it over the session.** It runs `dmzctl host rollback` there (the takeover's own
  way back) and waits for it to finish, or at least stops keepalived, dhcpcd-wan and the guard, before it reverts the first node. If the session is gone,
  it reverts the first node and prints in capitals that the second box may hold the LAN address and the WAN until its window ends, and how to stop it at
  its console (`dmzctl host rollback`, or power it off).
- C. B, and also: until the second box is confirmed, its keepalived starts in a mode that never takes the addresses (a forced BACKUP or fault state
  until the confirm), so a lost session cannot cause a duplicate either.

## Recommendation

C. B closes the case that happened, and C also covers a dropped session, which is how the takeover window was meant to be used. Both come with a bed
scenario that fails the pairing on purpose and checks that only the first node holds the LAN address and the WAN afterwards.

## Decision

Owner (2026-11-29), verbatim: "q-alert-4: option b; q-ha-36: add a --no-journal option.  If it's not set, we journal; q-ha-37: options c, no takeover until confirmed;"

Option C:
- Until the second box is confirmed, its keepalived never takes the shared addresses (no takeover before the confirm), so a failed pairing or a lost
  session cannot leave a second holder of the LAN gateway or the WAN.
- On a failure after the second box's takeover, `ha add` first rolls the second box back over the session (`dmzctl host rollback`) and waits for it,
  then reverts the first node. If the session is gone it reverts the first node and says plainly how to stop the second box at its console.

## Actions

- [x] cli.md R-CLI-79/R-CLI-80, contracts/ha-add.md, HA-ADD.md: the hold and the new way back (2.0.29); tests `TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst`,
  `TestBringUp_QHA37_SecondBoxHeldUntilConfirmed`.
- [x] The KVM bed: V18 (a failed pairing leaves exactly one holder of the LAN address and the WAN); V15 checks the hold and the release.
