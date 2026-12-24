---
id: Q-MIG-6
title: "Should the migrator carry *Sense's access to the box exactly, instead of dmzd's default to-the-box presets?"
status: decided
raised: 2026-12-21
decided: 2026-12-24
decider: owner
blocks: [R-FW-59, R-MIG-4]
spec: [docs/spec/firewall.md R-FW-59, docs/spec/migrate.md R-MIG-4]
related: [Q-FW-21, Q-FW-1]
issues: []
superseded_by:
kind:
---

# Q-MIG-6: Should the migrator carry *Sense's access to the box exactly, instead of dmzd's default to-the-box presets?

Decision: A: the migrator derives each zone's to_local and wan_to_local from the export's rules; the lock-out guard keeps LAN ssh.

## Question

The rule replay (TestNetns_RFW59_ExportReplay) sends packets through a migrated ruleset and compares each verdict with what pf decides for
the export. Through the box it now agrees, but **to the box itself** the migrated file is wider than the *Sense box was:

- every zone gets `lan_to_local: [icmp, ssh]` (and `dns` when the resolver is on), whatever the export's rules say. A DMZ that had no rule
  to the firewall on *Sense can ping the dmzd box and reach its ssh;
- the WAN gets `wan_to_local: [icmp]` (report-63, dmzd's default), also when the export's WAN rules never admitted ping.

Both are decisions of their time: the migrator was written before dmzd had filter rules (Q-FW-21), and the lock-out guard needs one zone
that admits ssh (Q-FW-1). Now the rule model can say exactly what the export said.

## Options

- **A, exact.** The migrator derives each zone's access to the box from the export's rules: `to_local: []` on a zone whose *Sense rules
  never reached the firewall, the to-self rules written as rules; `wan_to_local: []` unless a WAN rule admitted ping. The lock-out guard
  (R-FW-56) still keeps ssh from the LAN, as *Sense's anti-lockout rule does. The report lists each zone whose access narrowed.
  Cost: a box migrated this way answers less than a hand-written dmzd file by default; the admin widens it on purpose.
- **B, the defaults, reported.** Keep `[icmp, ssh]` for every zone and `[icmp]` on the WAN; the report names each zone and service that is
  now open and was not on *Sense. Cost: the migration widens access to the firewall itself unless someone reads the report.

## Recommendation

**A.** A migration should not open the firewall itself wider than it was; the lock-out guard already covers what the defaults were for.
Until this is decided the replay logs these differences as "to-the-box preset (Q-MIG-6)" and does not fail on them.

## Decision

Owner (2026-12-24), verbatim: "q-rt-4: option a; q-mig-6: option a"

A. The migrator derives each zone's access to the box and the WAN's from the export's rules instead of dmzd's defaults; the lock-out guard (R-FW-56) still keeps ssh from the LAN; the report lists each zone whose access narrowed; the replay judges to-the-box probes strictly.

## Actions

- [x] (A) The migrator derives `to_local` per zone and `wan_to_local` from the export's rules; the report lists each narrowing; R-FW-59 and
  R-MIG-4 say so; the replay judges to-the-box probes strictly.
