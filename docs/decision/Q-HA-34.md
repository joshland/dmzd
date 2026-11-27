---
id: Q-HA-34
title: "Does one missed gateway ping make a guarded VIP pair's WAN 'down', or three in a row as R-HA-3's keepalived check had?"
status: decided
raised: 2026-11-27
decided: 2026-11-27
decider: owner
blocks: [stable performance, failover and soak runs on rig 1 under WAN load]
spec: [docs/spec/ha.md R-HA-3 item 3, R-HA-25 rule 1 and gap (c), R-HA-33]
related: [Q-HA-16, Q-HA-18, Q-HA-25]
superseded_by:
---

# Q-HA-34: Does one missed gateway ping make a guarded VIP pair's WAN "down", or three in a row as R-HA-3's keepalived check had?

## Question

In a VIP pair with the guard (R-HA-33) and a static WAN, keepalived no longer pings the gateway itself: it tracks the guard's verdict file `dmz_wan` at
weight -60 (R-HA-25 gap (c)). The guard pings the gateway once a tick (`ping -c 1 -W 1`, a tick per second) and writes "down" in the **first** tick
with no answer, because R-HA-25 rule 1 says "a real failure is always acted on at once" (`TestWAN_RHA25_VerdictFileFollowsTheDampedGateway`: "a real
down is acted on in the tick it is seen"). The keepalived script that the file replaced (R-HA-3 item 3) needed `fall 3` (three failed checks, two
seconds apart). Should a single lost ICMP echo count as a real WAN failure?

## Context

Rig evidence, perf run 896 (2.0.17, 2026-11-27), phase Q: three seconds into the load (six iperf3 flows through the site tunnels, the WAN link full),
hosta logged `Changing effective priority from 150 to 90`; hostb became master at 10:10:57, hosta took the role back at 10:11:08 after the WAN
class's 10 s hold-up. Every flow through rig 1 stalled for the rest of the window ("idle timeout for receiving data"); the five other perf runs of the
day (884, 891, 894, 895 and phase P of 896) did not fail over. Why the flows did not resume: the failover suite (run 898, the same build) shows the site tunnels follow the role through two changes (every flow's longest silence 12 to 26 s, limit 120), and its `G.handshakes` failures were the harness checking a partner that was standby again (63a89d4). In run 896 the failover came 6 s after the flows started, during iperf3's stream setup, which it does not survive. The trigger is the whole problem.

So under a saturated WAN, one dropped ping moves the VIP, the conntrack sync and the site tunnels twice within 11 s.

## Options

- **A. Three consecutive misses, then down at once (recommended).** The guard counts consecutive failed gateway pings and reports the raw WAN as
  down at the third (about 3 s at one tick a second); after that, rule 1 holds unchanged: the damped verdict is never delayed. It is R-HA-3's `fall 3`
  carried into the guard; the R-HA-25 test changes to "three missed ticks". Cost: a real WAN loss demotes the primary about 2 s later than today.
- **B. Keep one miss (today).** A WAN that loses one echo under load fails the pair over. The perf, failover and soak runs on rig 1 stay exposed to it.
- **C. A configurable `ha.wan_check.fall`** (default 3). A also becomes a key; more surface for a value nobody has asked to change yet.

## Recommendation

A. "A real failure" in rule 1 is the decision layer's promise once a failure is known. It is not a reason to treat one lost ICMP echo as a failure.
R-HA-3 already said what a failed gateway looks like, and the guard took over its weight but not its `fall`.

## Decision

Owner, 2026-11-27: "q-ha-34: option c with the 3s defaults.  Best of A&C in one option"

C with A as its default: the key `ha.wan_check.fall` (1 to 10, default 3). The guard of a guarded VIP pair reports the WAN down at the third consecutive missed gateway ping
(about 3 s at one tick a second) and then acts at once (rule 1 unchanged); an unguarded pair's keepalived `dmz_wan_check` takes the same value as its `fall`.
The default leaves every golden as it was.

## Actions

- [x] R-HA-25 gap (c) and R-HA-3 item 3: `ha.wan_check.fall`, default 3 (2.0.20).
- [x] Code: the counter in the guard's WAN observation (`internal/ha/damping.go`), the key's validation, keepalived's `fall`, the guard settings file; `TestWAN_RHA25_VerdictFileFollowsTheDampedGateway` changed; TestWAN_RHA25_QHA34_FallConsecutiveMissesMakeTheWANDown (two misses and an answer move nothing), TestHAWanCheck_QHA34_Validate, TestHAWanCheck_QHA34_FallReachesKeepalivedAndTheGuard, TestBuildConfig_QHA34_WanFall.
- [ ] Rig: perf P Q and failover F G again on rig 1.
