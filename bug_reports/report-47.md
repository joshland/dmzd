# report-47: connections open before the takeover are dropped for good (no mid-stream pickup on a box that had no firewall)

- **Status:** fixed in 1.40.82 (local KVM proof: tests/vm/flow.py V12; rig proof pending)
- **Found:** 2026-11-22, rig 1b runs 760 (hostb-2) and 763 (hosta-2, 1.40.81): seconds into the takeover the CI runner reported
  `deadline_exceeded` and the log shipper stopped, while new traffic (chrony resolving and reaching an NTP pool server) worked. Reproduced on the
  local KVM bed.
- **Area:** cli (takeover)
- **Requirements:** R-CLI-52 (new F8), R-NET (sysctl), R-FW (`ct state invalid drop`)
- **Severity:** critical for remote operation: every long-lived connection of the box is cut by the takeover (a CI runner, a log shipper, an
  admin's ssh session) and hangs until TCP gives up; a node run by a CI runner is lost for the run

## What happens

A box with no firewall has no conntrack entries for its open connections. The takeover's apply sets `net.netfilter.nf_conntrack_tcp_loose = 0`
(single node: no mid-stream pickup, a security requirement) and loads a ruleset with `ct state invalid drop`. conntrack never adopts a TCP flow
it did not see begin, so every later packet of a connection opened before the takeover is INVALID and dropped.

## Reproduction

`python3 tests/vm/flow.py V12`: a TCP connection from the guest sends a line every 2 s; on 1.40.81 it answers 6 times and then hangs (`ss`: the
segment retransmitted with backoff), while the takeover confirms.

## Fix and test

Before the apply the takeover loads a table `inet dmz-adopt` that only makes conntrack track every packet (no drop rule) while the kernel's loose
pickup is still on, and waits 8 s (`AdoptWait`) so the live connections pass a packet and are adopted as established. The table is deleted after
the apply; the rollback script deletes it too. TestTakeover_RCLI52_AdoptsOpenConnectionsBeforeTheApply. V12 passes on 1.40.82 (27 replies across
the takeover, none missed).

A connection idle for longer than the window is still not adopted and will stall at its next packet; the takeover is run from the console
(FIELD-RUNBOOK step 3) for that reason.
