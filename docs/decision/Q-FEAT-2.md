---
id: Q-FEAT-2
title: "DHCP for remote subnets through relays"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/05-dhcp.md, formula:docs/spec/17-not-built.md]
related: [Q-DHCP-1]
kind: project
superseded_by:
---

# Q-FEAT-2: DHCP for remote subnets through relays

## Question

Should Kea serve subnets that are not local zones, reached through DHCP relay agents (helpers) on other routers?

## Context

Raised with Q-DHCP-1. Today Kea serves one subnet per local LAN zone. A relayed subnet needs its own pool and options, a subnet id that is stable (Q-DHCP-1), the firewall to admit relayed DHCP (UDP 67 from the relay's address), and a route back to the relay.

## Decision

Owner (2026-10-27), verbatim: "later tier, probably next"

Later tier, probably **Next** (the former platform spec). Q-DHCP-1's stable subnet ids are still written so relayed subnets fit.

## Actions

- [x] the former platform spec: Next tier; 17-not-built row (2026-10-27)
