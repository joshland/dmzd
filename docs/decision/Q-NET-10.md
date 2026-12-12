---
id: Q-NET-10
title: "Should dmzd announce its static WAN addresses with gratuitous ARP when it adds them?"
status: decided
raised: 2026-12-12
decided: 2026-12-12
decider: owner
blocks: []
spec: [config.md wan.secondary, wan.address]
related: [Q-FW-10]
superseded_by:
kind:
---

# Q-NET-10: Should dmzd announce its static WAN addresses with gratuitous ARP when it adds them?

Decision: A, with `wan.suppress_garp: true` to switch it off: announce each static WAN address an apply adds, and all at carrier up.

## Question

When an apply puts a static IPv4 address on the WAN (`wan.address`, each `wan.secondary`), should dmzd send gratuitous ARP for it, so that the
ISP's router and every neighbour on the WAN segment forget a MAC they cached for that address before?

## Context

Today nothing announces a static WAN address (Linux sends no gratuitous ARP when an address is added; only the HA VIPs are announced, by keepalived
or the elector). A neighbour that cached the address at another box's MAC keeps sending there until its entry goes stale and its unicast probes
fail: several seconds to minutes, depending on the neighbour.

Evidence: report-55 (the "N7 snat flake", open since November). On rig-2 the single node's SNAT to a secondary WAN address failed in every run where
an earlier phase had put that address on another node: the far end answered to the old MAC, and found the single node only after its unicast probes
failed, about 10 s later, past the client's timeout. The rig harness now clears the far end's entry before the test; a real ISP router cannot be cleared.

Where it matters in the field: the OPNsense cutover moves the WAN address, and its secondaries, from the old box to dmzd (R-MIG-18); a box replaced
by a spare with a new NIC; a secondary moved between two standalone boxes.

## Options

- A. Announce every static WAN IPv4 address an apply adds, and each one at the WAN's carrier up: three gratuitous ARPs (request form) a second apart.
  Cheap; an ISP that refuses gratuitous ARP ignores it.
- B. As A, plus a `dmzctl wan announce` for an operator to repeat it by hand after a cutover.
- C. Nothing: document that after moving a WAN address the ISP's ARP entry may need clearing (a call to the ISP, or waiting out its timer).

## Recommendation

A. The cutover is the field plan's next step, and the failure (minutes of a dead WAN address after a cutover) is hard to see from the box.

## Decision

Owner (2026-12-12), verbatim: "q-net-10: yes. definitely. We can add an interface flag to suppres_garp that will block this behavior.  I can't imagine why anyone would do that, but still, admins in control."

Option A, with a switch: R-NET-15. The static WAN address and its secondaries are announced (three gratuitous ARP rounds a second apart) when an apply
adds them and when the WAN's carrier comes up; `wan.suppress_garp: true` (schema 2) stops both. The flag is on the WAN, the only interface dmzd
announces static addresses on.

## Actions

- [x] R-NET-15, the apply step, the daemon's carrier watch, `wan.suppress_garp`, tests (2.1.90).
