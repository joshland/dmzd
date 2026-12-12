---
id: Q-CLI-25
title: "Join a secondary without carrying the pairing token by hand"
status: decided
raised: 2026-12-09
decided: 2026-12-11
decider: owner
blocks: []
spec: [cli.md]
related: [Q-CLI-13, Q-CLI-24, Q-CLI-23]
superseded_by:
kind:
---

# Q-CLI-25: Join a secondary without carrying the pairing token by hand

Decision: The secondary is joined from the primary with `dmzctl ha add`; bootstrap --join is not extended (no B); bootstrap's future is Q-CLI-26.

## Question

Owner, 2026-12-09: "the entire process of getting the --join code is not goign to be easy for the average admin. If this is seriously how we're
going to do this, we need to include jq in the dmzd pacakge reuqiremnets."

Q-CLI-13 (2026-10-31) chose the token: the primary prints a one-time token holding its HA address, its host-key fingerprint and a nonce, and the
secondary pulls the secrets over SSH with it.

- **The token is over 400 characters.** On two consoles with no shared clipboard it cannot be carried at all; only an admin with an SSH session
  to both nodes can paste it.
- **It is shown only while it is valid and unused.** After a used or expired token, `bootstrap` prints "No pairing token to show" and the admin
  needs `--new-token` (`internal/ctl/bootstrap/bootstrap.go:627-645`). Reading it out of `pairing.json`, the field workaround, needs jq.

Since 2.1.65 (report-116) the join logs in to the primary as the admin, with the admin's password and sudo. That login already proves the admin
may change the primary, and the secondary's node.yml already names the primary (`ha.peer`). The token carries only one thing the login does not:
the pin of the primary's host key.

## Options

- A: keep the token. Add `dmzctl bootstrap --token`, which prints only the token and issues a new one when the last is used or expired. No jq.
  The token still has to be carried.
- B: a join without a token. `sudo dmzctl bootstrap --join` on the secondary:
  1. Takes the primary from `ha.peer` (or `--primary ADDR`).
  2. Shows the primary's host-key fingerprint and has the admin compare it with the primary's console (`dmzctl bootstrap` prints it there), the
     way `ha add` confirms the second box (R-CLI-79).
  3. Logs in as the admin, with password and sudo.
  4. Has the primary issue the one-time nonce inside that session.

  The token stays accepted, for scripts and for an admin who prefers it. Q-CLI-13's guarantees hold: nothing crosses in the clear, and a wrong
  host is refused, by the admin's comparison instead of the token.
- C: drive it from the primary, as `ha add` does: `dmzctl ha join LOGIN@SECONDARY` pushes the bundle. Cost: a second way to pair, beside
  `bootstrap`.
- D: add jq to the package dependencies and document `jq -r .token /var/lib/dmz/bootstrap/pairing.json`. Not recommended: it puts the admin into
  dmzd's state files.

## Recommendation

B, with A's `--token` as the small step now. B removes the only value an admin has to carry between the nodes, and fits part D of Q-CLI-24
(`bootstrap` across the whole lifecycle).

## Decision

Owner (2026-12-11), verbatim: "q-cli-25: I think that dmzctl ha add is probably the most natural path.  I think that bootstrap might be a failed concept"

The answer is option C with the command that exists: `dmzctl ha add` on the primary already reaches the second box over SSH as the admin, confirms it (R-CLI-79), and carries the document and every common secret, so no token is carried by hand. The documented way to pair is `ha add`; `bootstrap --join` keeps working as it is, and neither A (`--token`) nor B (a tokenless join) is built. Whether `bootstrap` stays at all is a separate question, raised as [Q-CLI-26](Q-CLI-26.md).

## Actions

- [x] The owner's choice: `ha add`.
- [x] The bootstrap section of cli.md names `ha add` as the way to pair.
- [ ] Q-CLI-26: bootstrap's future.
