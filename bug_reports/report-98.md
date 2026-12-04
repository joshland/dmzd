# report-98: egress pinned to the VIP: during a hard failover cliw sees the node's own address as the source

- **Status:** open (second occurrence; a flake until now)
- **Found:** 2026-12-04, rig run 1223 (stage 1, build `a60dcf6d`, 2.1.4), `B.R2.egress-pinned` on cli1: "pinned to the VIP: cliw saw only ['10.77.5.160', '10.77.5.170'] through the hard failover (want [10.77.5.170])". The first time was run 1040 (2.0.45); run 1043 on the next build passed and it was treated as a flake until it failed again (docs/dev/summaries/2026-11-30-2300.md).
- **Area:** firewall NAT with HA (VIP pair, rig-1)
- **Requirements:** R-NAT-3 (the pinned source), R-HA (failover)
- **Severity:** low to medium: a flow that should keep the VIP as its source shows a node address for part of a hard failover; the outage itself passed (256 probes, longest 1.0 s)

## What happens

Suite B round 2 stops keepalived on the active node (`systemctl stop keepalived`) while cli1 sends probes to cliw, with egress pinned to the VIP (`10.77.5.170`). cliw records the probes' source addresses and saw `10.77.5.160` as well, a node address.

## Expected

Only the VIP as the source, before, during and after the failover (R2.egress-pinned).

## Reproduction

Rig phase B on rig-1 (`rig-suite.yml --suite "phases: B; he: off"`); it fails about once in the runs so far (1040, 1223; passes in the others).

## Where in the code

Not found. Unverified suspects, to be checked in the journal of both nodes around the failover (Loki, `{rig="dmz",host="hosta"}`): a flow created in the interval where the new master has the VIP not yet (or the old one has already lost it) takes the interface address by the implicit masquerade instead of the pin; conntrackd committing an entry with the node address (the same mechanism as the NAT-less entries of report-84).

## Fix and test

None yet. The first step is the step timeline of R-HA-48 (2.1.5) in the next run, which shows when the VIP and the pin are in place relative to the first probe.

## Related decisions

Q-HA-42 (the order of the commit and the pivot).
