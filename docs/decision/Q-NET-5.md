---
id: Q-NET-5
title: "F-1: CAKE traffic shaping on the WAN, and how to find the real line speed"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [F-1]
spec: [docs/spec/network.md, docs/spec/firewall.md, docs/spec/ha.md, docs/spec/cli.md]
related: [Q-NET-4, Q-HA-4]
superseded_by:
---

# Q-NET-5: F-1: CAKE traffic shaping on the WAN, and how to find the real line speed

## Question

Owner, 2026-11-13: "raise that record, and make some suggestions about using the firewall to detect actual line speed.  I like it and CAKE will be a good addition to the overall package.  Shaping shuld be optional, but easy to set up."

What are the config keys, how is ingress shaped, what happens on an HA failover, and how can dmzd help the admin find the line speed to configure?

## Context

CAKE (a Linux qdisc) shapes the WAN to just under the real line rate so the router, not the modem or ISP, owns the queue; that keeps latency low under load (bufferbloat) and shares the link fairly per host. It only works when the configured rates are close to the real rates: too high and it does nothing, too low and it throws bandwidth away. dmzd has no shaping today (REMEDIATION_PLAN F-1, Phase 3). Egress is a qdisc on the WAN interface. Ingress cannot be shaped directly: incoming WAN traffic is redirected to an IFB device that carries the CAKE qdisc. An HA pair with a shared WAN has a pivot (the active node owns the WAN address), and the netlink state of a qdisc is per node. The MTU probes of Q-NET-4 (DF ping sweep) already exist in the design and tell the link's real MTU.

## Options

**Config shape.**
- **A. Minimal, optional:** `wan.shaping: {down, up}` (bit/s with units, `450mbit`), absent = no shaping. `overhead` defaults to `ethernet`; `wan.shaping.overhead` takes CAKE's keywords (`ethernet`, `docsis`, `pppoe-ptm`, `bridged-ptm`, `pppoe-vcmux`, ...) or a number of bytes; `wan.shaping.nat` (default true, per-host fairness behind NAT) and `wan.shaping.ack_filter` (default false, upstream only) are the only other keys. One thing to set, everything else defaulted.
- **B. A (all of it) plus `wan.shaping.percent`** (headroom applied to a measured value, default 95).

**Ingress.** IFB device `ifb-<wan>` created by networkd/dmzd, a tc ingress redirect on the WAN, CAKE on the IFB. The same keys, `down` applies to the IFB. Alternative: shape ingress only on the LAN side (a CAKE qdisc on each LAN zone's egress), which needs no IFB but misses traffic to the router itself.

**HA.** With a shared WAN or a VIP pair the shaper belongs on whichever node is active: it is applied on becoming active and removed (or left idle with no traffic) on the standby; a failover re-applies within the same role-change hook; `dmzctl ha status` shows it. Alternative: both nodes always shape (the standby sees no traffic): simplest and no hook, only qdisc state.

**Finding the line speed** (what the firewall can do for the admin; every one of these is a suggestion that the admin accepts, none changes the config by itself):
1. **`dmzctl shaping measure` (active, on demand, never on a timer).** Runs a short bulk download and upload against a target while a latency ping to the same host runs, reports sustained throughput and latency rise under load, and prints the `wan.shaping` snippet at the headroom percentage. Targets: the admin names one (`shaping.measure_target`: an iperf3 server, an HTTP file); the built-in default is the owner's call, like Q-NET-4 (a well-known public HTTP speed endpoint, or none). It runs before shaping is on, or with shaping temporarily off, otherwise it measures the shaper. On the rig the target is clic.
2. **Passive observation.** Peak sustained throughput per direction from the kernel's interface counters over a window (days); a lower bound for the line speed, shown by `dmzctl shaping status` as "seen up to N". It cannot find the ceiling of a link that was never saturated.
3. **Link-layer overhead from the MTU sweep (Q-NET-4).** A passing MTU of 1492 suggests PPPoE; 1480 a 6in4 tunnel; 1500 plain Ethernet or DOCSIS; the doctor suggests the `overhead` keyword, marked as a guess.
4. **Bufferbloat grade (`dmzctl doctor`).** Latency to the doctor's targets, idle and under the measure's load; a large rise with no shaper configured is a finding ("bufferbloat: shaping would help", pointing at `dmzctl shaping measure`).
5. **Continuous autorate (later, optional).** For links whose speed changes (LTE, Starlink, DOCSIS evening congestion): adjust the rates from RTT to reflectors while loaded, in the manner of cake-autorate. A long-running controller with its own failure modes: not part of F-1, a follow-up (F-14) if wanted.
6. **Modem sync rate** (DSL, a modem with a status page or SNMP) is out of scope: device specific.

**Easy setup.** `dmzctl shaping setup` walks measure (1), shows the snippet and the effect, and writes nothing; applying is a config edit through plan/apply as always (rollback timer included). `wan.shaping: {down: 450mbit, up: 40mbit}` is the whole config for the typical case.

## Recommendation

- **A** (optional, two required keys, defaults for the rest); `percent` only in the measure's output (the config holds final numbers, no hidden arithmetic).
- **Ingress via IFB** (the shaper also covers traffic to the router itself).
- **HA: shape on the active node**, applied by the role-change path (R-HA-30 limits the rate of role changes already); the standby keeps no shaper.
- **Line speed: 1, 3 and 4 in F-1** (measure, overhead hint, bufferbloat finding in doctor, `dmzctl shaping setup`), **2 as a cheap status line**, **5 later** as F-14. Default measure target: none built in unless you name one (a speed test sends data to a third party you did not pick); the rig uses clic.
- Shaping off by default; no requirement without a named test; goldens change only for configs that set `wan.shaping`, so no existing golden moves.

## Decision

Owner (2026-11-13), verbatim: "I think that your defaults are reasonable, let's add shaping measure to a future improvements, and work as hard as we can to complete the remediation and push all of this out, including the time sync."

So the recommendation stands: shaping optional and off by default, `wan.shaping: {down, up}` with the overhead keyword defaulting to Ethernet, ingress via IFB, HA shapes on the active node, no built-in measure target. **`dmzctl shaping measure` (and `shaping setup`, which is built on it) move to the future improvements** as F-15; continuous autorate is F-14. F-1 is therefore: the keys, the renderer (egress qdisc, IFB ingress), the HA active-node rule, the overhead hint from the MTU sweep (3), the doctor bufferbloat finding (4) and the passive peak as a `dmzctl shaping status` line (2).

## Actions

- [ ] Requirements in network.md (R-NET shaping keys, IFB), ha.md (the active-node rule), cli.md (`dmzctl shaping measure|setup|status`), alerts (the doctor finding and its id).
- [ ] Schema entry `wan.shaping` (the owner's file; ask before editing).
- [ ] Renderer (networkd/tc), the role-change hook, unit tests, a golden example with shaping (`make golden-update`, named test, rows in GOLDEN-CHANGES.md).
- [ ] Rig: a phase that sets shaping on hostc and hostb/hosta, checks the qdisc, the IFB and the failover re-apply; the latency-under-load check through clic.
