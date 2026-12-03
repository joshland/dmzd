---
id: Q-NET-8
title: "An optional uplink pinger: targets, defaults, and what it does with the answer"
status: decided
raised: 2026-12-02
decided: 2026-12-03
decider: owner
blocks: []
spec: [alerts.md]
related: [Q-HA-31, Q-ALERT-4]
superseded_by:
---

# Q-NET-8: An optional uplink pinger: targets, defaults, and what it does with the answer

Decision: Option C: an optional pinger (gateway by default, optional targets), alerts and metrics, no HA effect; extended once multi-WAN exists.

## Question

2.0.60 pings the WAN gateway of an HA node for AL-WAN-3 (R-ALERT-13, report-93). The owner asks for a configurable pinger instead of one fixed probe.

## Context

Owner, 2026-12-02, verbatim: "I think that we need to add an optional gateway pinger.  If enabled, it should default to the provider gateway.  It can take an optional endpoint to ping.  IDK what other means should be used for this.  It is possible that we should allow multiple points to ping.  We should create an optional default ping target of 1.1.1.1 and 8.8.8.8.  We should also have a default option to ping the dhcp lease dns endpoints."

The field outages of 2026-12-02 (INV-6) were found by the gateway ping failing; a gateway that answers while the internet is gone is the case a second target would catch. A gateway that blocks ICMP would make a gateway-only probe a false alarm.

## Options

Targets (a list, each optional): `gateway` (the default when the pinger is on), `dhcp_dns` (the DNS servers of the WAN lease), `public` (1.1.1.1 and 8.8.8.8), or explicit addresses.
- A. Alert only: the pinger raises an alert per target class and affects nothing else. Simple; no flapping risk.
- B. A also feeds the HA decision: a node whose targets all fail lowers its keepalived priority like `dmz_wan_check` does today (and Q-HA-31's WAN heartbeat). Matches the intent of an uplink check; risks a failover for a shared upstream outage that a standby cannot fix.
- C. A, plus the results exported as metrics (`dmz_uplink_target_up{target}`, latency) so graphs show every outage, with B left to `ha.wan_check`.

Rule for "down": all targets fail for 60 s (any-fails would trip on one provider's DNS being slow); the alert names which targets failed.

## Recommendation

Option C. Config under `wan.monitor` (`enabled`, `targets: [gateway, dhcp_dns, public, <ip>...]`, `interval`, `down_after`). Off by default, except that an HA node keeps the 2.0.60 gateway alert. ICMP only; the public targets are opt-in because a firewall that pings out unasked is a choice for the owner. Whether it should ever drive failover (B) is a separate decision, since a shared-WAN pair has the same uplink on both nodes.

## Decision

Owner (2026-12-03), verbatim: "Q-nET-8: idk what all of the optons are, but C sounds like my intended shape.  We will extend this once we have multi-wan/multi-upstream support."

Option C as recommended: `wan.monitor` (off by default; an HA node keeps the 2.0.60 gateway alert), targets `gateway` (the default when enabled), `dhcp_dns`, `public` (1.1.1.1, 8.8.8.8) and explicit addresses, results as metrics and alerts, and no effect on HA. Multi-WAN and multi-upstream extend it later.

## Actions

- [ ] Spec: requirements under R-ALERT or a new R-NET entry, the config keys, the metrics and the alert ids.
- [ ] Model, schema and validation for `wan.monitor` (schema 2 is dmzd's own and generated, no owner patch).
- [ ] Probe, metrics and alert rules; doctor line.
