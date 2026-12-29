---
id: Q-HA-60
title: "Moving a *Sense HA pair to dmzd one box at a time: a persistent hold, test windows and a role swap"
status: decided
raised: 2026-12-20
decided: 2026-12-28
decider: owner
blocks: [R-MIG-18]
spec: [docs/spec/ha.md, docs/spec/migrate.md, docs/spec/cli.md]
related: [Q-MIG-5, Q-APPLY-11, Q-CLI-22]
issues: [dmzd#11]
superseded_by:
kind:
---

# Q-HA-60: Moving a *Sense HA pair to dmzd one box at a time: a persistent hold, test windows and a role swap

Decision: Held keeps every shared address offline; `ha swap` is built; no timer: the cutover takes the shared addresses when the old CARP pair lets go and gives them back, held again, when it returns.

## Question

The owner wants to convert an OPNsense HA pair one box at a time, with as much time between the steps as needed, and asked for a plan
(2026-12-20, to the UI developer's session, issue dmzd#11). Owner, verbatim:

> "for HA cut overs, we should make a plan to convert the pairs one at a time. We have complex cut-over mechanics. We want to be able to bring
> up the secondary as a forced-maintenance and have maintenance persist. In my plan, I would migrate the secondary, with the master online. THen
> we would arrange a maintenance period where we coudl bring the secondary online."

> "This is for routing testing prior to cutover. We need a path to allow conversions to dmzd. THink of an HA Pair, we can create a migration
> window, but maybe we want to keep them handy or else it might take a while. I need to be able to bring this up, run a safe test by scheduling
> time to test the backup, then take the master down, then some separate process to take over the master once we have confidence. That means I
> need to "ha add" a new node, but that new node will be the primary. Maybe the right approach is just to have this new node be the dmzd primary,
> and once I confirm the migration to dmzd, to swap the identities of primary/secondary"

Already answered (owner, to the same session, multiple choice):

| Question | Answer |
|---|---|
| How is the persistent hold switched on? | "dmzctl only" (not a gateway.yml key) |
| How is it released? | "Typed host name (Recommended)": as the protected-mode seal (R-HA-52) |
| What does AL-HA-17 (maintenance on for more than 4 h) do for a persistent hold? | "Info, not warning (Recommended)": shown in `ha status` and the MOTD |

Three points are still open; they are the options below.

## Context

The flow, as the UI developer's session read it and as checked here:

1. **Beside.** The OPNsense secondary's hardware gets dmzd with the migrated configuration in the parallel posture (Q-MIG-5, R-MIG-16: its own
   addresses, DHCP off, no CARP address in `ha.vip`) while the OPNsense primary serves. A dmzd node cannot join the OPNsense pair (CARP and
   pfsync against VRRP and conntrackd): it is a standalone node.
2. **Held.** It stays held for as long as needed and survives reboots.
3. **Test window.** In a scheduled window the OPNsense primary goes down, the dmzd node takes the old addresses (`migrate cutover`, R-MIG-18),
   routing is tested; then either keep it, or go back to OPNsense and hold the node again.
4. **Pair.** `dmzctl ha add` on the dmzd node makes it the primary and the OPNsense primary's hardware the secondary (what `ha add` does today).
5. **Swap**, optional: the roles back to the original hardware layout.

What exists: maintenance is `/run/dmz/ha.maint` (R-HA-6), on tmpfs (a reboot clears it) and a priority weight of -80, so a node with no peer
still becomes MASTER; dmzd never reverts it (R-CLI-39); AL-HA-17 warns after 4 h; scheduled maintenance (R-CLI-40) is planned. The seal
(R-HA-52, R-HA-53) is the model for a persistent state released by typing the host name. **`dmzctl migrate cutover` (R-MIG-18) is planned, not
built**: step 3 needs it whatever is decided here.

**Why the dmzd node cannot be the pair's secondary** (owner's question, 2026-12-20). OPNsense shares addresses with CARP, dmzd with
VRRP (keepalived). Both are IP protocol 112 to 224.0.0.18 with the same virtual MAC range, but the packets differ (CARP signs each one with
an HMAC of its password), so neither side can read the other's adverts, and states sync through pfsync against conntrackd. A dmzd node in
the CARP group would hear no master it understands, become master itself, and both boxes would answer for the shared addresses. The migrator
copies the CARP VHID into `ha.vrid` (internal/migrate/opnsense/ha.go), so a converted file with `ha.vip` beside a live CARP pair collides
on the same id; the parallel posture (R-MIG-16) leaves `ha.vip` out for that reason. On the OPNsense side, Interfaces > Virtual IPs > Status
"Temporarily Disable CARP" releases the addresses without powering the box off, which makes going back after a test window quick.

## Options

**Point 1, what "held" means.** Before step 4 the node has no VRRP, so maintenance in the R-HA-6 sense has nothing to act on.

- **A. A hold is a migration state** (recommended): kept under `/var/lib/dmz`, read at boot before anything takes an address; while held,
  `migrate cutover` refuses (naming the hold) and the node stays in the beside posture; after step 4 the same hold makes keepalived's node
  stay BACKUP (a `track_file` with a weight that cannot be overcome, not the -80 of R-HA-6). One state, both before and after pairing.
- **B. Two states**: a migration hold before pairing, and persistent maintenance (R-HA-6 kept on disk) after. Closer to today's words, but two
  things for the admin to know and release.

**Point 2, the test window.**

- **A. The cutover's confirm window** (R-CLI-54, minutes) is the test: not confirmed, it rolls back to the beside posture and the hold.
- **B. A timed window** (recommended): `dmzctl migrate cutover --window 2h` applies and confirms, and at the end of the window goes back to the
  beside posture and the hold unless `dmzctl migrate keep` was run; routing tests take longer than a confirm window, and a forgotten test window
  must not leave the node serving.

**Point 3, the roles.**

- **A. No swap** (recommended first): the dmzd node stays primary; the roles say which box was migrated first. A swap later is a new decision.
- **B. `dmzctl ha swap`**: exchanges the base priorities (150/100), the Kea server names (`dmz-primary`/`dmz-secondary`, R-HA-16) and the seal
  (R-HA-53 seals the primary) on both nodes in one confirmed change. Every role-keyed piece has to move together; it is real work and its own
  rig block.

## Recommendation

1A, 2B, 3A, built in this order: R-MIG-18 (`migrate cutover`) first, then the hold (a new R-HA requirement, the seal's file and release model,
AL-HA-17 as info while held), then the window. The swap waits until a pair has run on dmzd and its absence is felt.

## Decision

Owner (2026-12-20), verbatim: "ok.  I can also pause pfSense.  We need to get the changes in place for sustained maintenance before I can do this."

Owner (2026-12-20), to the three points, verbatim:

- Point 1: "When HELD, we keep all VIPs off line."
- Point 2: "I don't think that we want to time it - can we reliably detect the end of the CARP or the box being paused?"
- Point 3: "Build `ha swap`"

Owner (2026-12-20), verbatim: "Additioanl notes here; when we migrate and put it into a forced maintenacne, the goal is to take over the box,
set the interface addresses, but keep all of the VIPs offline."

**Decided:**

- **1. Held means every shared address offline.** A persistent hold, set by `dmzctl` only, kept on disk and read at boot, released
  by typing the host name. While held the node brings up none of its shared addresses (`ha.vip`, the shared WAN address), before or after
  `ha add`, and in a pair keepalived stays BACKUP; `ha status` and the MOTD say so, and AL-HA-17 is an info notice, not a warning.
- **1a. What a held migration does.** The migrated node takes the box over (`dmzctl host takeover`) and sets the **interface addresses of the
  box it replaces** (the *Sense secondary's own addresses, from its export), not test addresses: that box is gone, so its addresses are free.
  Only the shared addresses (the CARP ones) stay offline. Read here, for the owner to correct: while held, the node also serves no DHCP and
  announces nothing by BGP for the shared networks (the old primary still serves them; a second DHCP server or a second announcement of the
  same prefixes is the beside node's risk of R-MIG-16), and the cutover turns those on with the addresses.
- **3. `dmzctl ha swap` is built:** the base priorities, the Kea server names (R-HA-16) and the seal (R-HA-53) move together on both nodes in
  one confirmed change.
- **2. No timer.** The window is decided by what the old pair does, not by a clock.

**Point 2, needs discussion: detecting that the old pair has let go.** Yes, with one condition. A CARP master (OPNsense or pfSense) sends
an advertisement every second or so (advbase 1 plus its skew) to 224.0.0.18 on every segment that has a shared address, and its MAC answers
ARP for those addresses. dmzd can watch both without sending anything:

- **Let go:** no CARP advertisement for the export's VHIDs on any of those segments for a few seconds, and no ARP answer for any of the shared
  addresses. "Temporarily Disable CARP" and a paused box both end in that state; OPNsense's persistent CARP maintenance does **not** (a lone
  node in maintenance keeps advertising, so it stays master and the node correctly waits).
- **Came back:** an advertisement for one of those VHIDs while the dmzd node holds the addresses. The node then releases them at once and
  goes back to held, with an alert and a journal line. This is what replaces the timer: the test window ends when the old box returns.
- **The condition:** the dmzd node must see the segments the CARP addresses are on (the export says which). A shared address on a segment the
  node has no interface on can't be watched, and the cutover refuses to take it.

So `migrate cutover` waits for "let go" (no override needed in the normal case) and follows "came back". Pausing pfSense or disabling CARP
starts a test; resuming it or re-enabling CARP ends it.

**Point 2, confirmed** (owner, 2026-12-28, asked "Do you confirm point 2: the cutover takes the addresses when the old pair's CARP adverts
stop, and gives them back and goes held when they return?"), verbatim: "Let's go ahead and accept your changes as planned.  I will need to
create some means of testing this better."

- **2 (decided). The cutover follows the old CARP pair.** It takes the shared addresses when the old pair has let go (no CARP advert for the
  export's VHIDs and no ARP answer for the shared addresses, on every segment they are on) and, when an advert for one of those VHIDs
  returns, releases them at once and goes held again, with an alert and a journal line. A shared address on a segment the node cannot see is
  refused. No timer.
- **Testing.** The owner will build a better means of testing this. Until then the watcher is proved on the local KVM bed with a peer that
  sends CARP adverts for a VHID and answers ARP for the shared address, then stops and resumes (let go, came back), before any rig run.

## Actions

- [x] The owner answers points 1 to 3 (2026-12-20; point 2 answered with a question, explained above).
- [x] The owner confirms point 2: the cutover waits for the old pair to let go and gives the addresses back when it returns (2026-12-28).
- [ ] R-MIG-18 `migrate cutover` built (bed first: a beside node, the old addresses, the rollback).
- [x] The hold: R-HA-59, `dmzctl ha hold`, `ha status` and MOTD lines, AL-HA-35 (info) in place of AL-HA-20, every shared address offline (2.5.15; local bed V33). A rig block is still to come.
- [ ] The CARP watcher: let go and came back (a requirement, its tests, a local bed scenario with a CARP-advertising peer).
- [ ] A better means of testing the cutover against a real CARP pair (owner, 2026-12-28: "I will need to create some means of testing this better").
- [ ] `dmzctl ha swap`: a requirement, its tests, a rig block.
