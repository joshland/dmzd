---
id: Q-NET-6
title: "Which link must be online at boot when dmzd requires none (a shared-WAN pair)"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: [R-SW-6, R-SW-7]
spec: [docs/spec/shared-wan.md]
related: [Q-HA-18]
superseded_by:
---

# Q-NET-6: Which link must be online at boot when dmzd requires none (a shared-WAN pair)

## Question

Every boot of a shared-WAN pair waits 120 s for `systemd-networkd-wait-online`, and Kea, keepalived and the resolvers (all
`After=network-online.target`) start only after it times out (report-57, rig run 802: Kea at 140 s, the guard ready 121.6 s after it started,
limit 73 s; VRRP master 123.9 s after the guard, limit 16.6 s). dmzd renders `RequiredForOnline=no` on every link of such a pair and leaves the
shared `wan0` unmanaged, and wait-online succeeds only when at least one link counts. Which link should count, or should dmzd change how its
services wait?

## Context

A VIP pair and a single box are not affected: their WAN is `RequiredForOnline=routable` (network.go), and Z on rig-1 passed. PLAN.md:113 wanted
"wait-online not failing the boot"; no requirement covers it. report-38 had the same symptom from a rig NIC; this one is dmzd's own rendering.

## Options

- A: in a pair with no required link, the first LAN gets `RequiredForOnline=routable`. Cost: a LAN without carrier at boot still waits the timeout.
- B: the HA link gets `RequiredForOnline=degraded` (its link-local address comes up within seconds, rig run 802). Cost: a dead HA link at boot waits.
- C: dmzd ships a drop-in for `systemd-networkd-wait-online.service` with a short `--timeout` (for example 10 s). Cost: every boot with a missing
  link still waits that long; touches a distro unit.
- D: A or B, and C as a cap.

## Recommendation

D with B: the HA link is up at boot on any working pair, and a 10 s cap keeps a broken link from holding Kea and keepalived for two minutes.

## Decision

Owner, 2026-11-25: "the startup I like option D.  THis is a critical path."

Option D. The owner named D without choosing between A and B; dmzd takes the recommendation, **B**: the HA link of a shared-WAN pair is
`RequiredForOnline=degraded`, and a drop-in caps `systemd-networkd-wait-online` at 10 s (R-SW-45). Choosing A instead is a one-line render change.

## Actions

- [x] Render the chosen `RequiredForOnline` and/or the drop-in, with a test and goldens; rig proof: Z on rig-sa (Z.B1.ready-after-guard, Z.B2.master-after-guard).
  Built in 1.40.98 (R-SW-45, TestOnline_RSW45_EveryPlanHasALinkThatCountsForOnline, goldens of the three shared-WAN examples); the rig proof is open.
