---
id: Q-AI-3
title: "dmz-mcp capture: the conntrack lookup of the captured flow and the further hints"
status: open
raised: 2026-12-06
decided:
decider: owner
blocks: [R-AI-12, R-AI-13]
spec: [docs/spec/ai.md]
related: [Q-AI-2, R-NAT-8, R-NAT-9, R-NAT-10, R-DHCP-15]
superseded_by:
---

# Q-AI-3: dmz-mcp capture: the conntrack lookup of the captured flow and the further hints

Decision: Not decided. Built provisionally as recommended: read-only `conntrack -L` for at most 4 flows, findings conntrack-no-nat, conntrack-unreplied, dhcp-to-vip, inbound-not-forwarded.

## Question

[Q-AI-2](Q-AI-2.md) fixed where a capture runs and what it may see; the owner's "MCP should hint towards things like missing NAT" (2026-11-30, 2026-12-06: "build
the dmz-mcp package capture") left a conntrack lookup of the flow and the R-DHCP-15 hint open. A conntrack entry is the kernel's own state, so it is a second
thing the `capture` token reads. May it, and which hints are added?

## Options

- K1. After the capture, dmzd runs `conntrack -L` (never another verb) with filters for the first 4 distinct TCP and UDP flows (three questions each: original,
  reply, translated direction) and puts the entries, with their NAT, in the answer; no payload, addresses as seen (as the packets). Alternative: no lookup; the
  model asks `dmz_conn`-style tools, which need a bigger scope.
- H1. Findings that use it and the box's configuration: `conntrack-no-nat` (a private source to a public destination with no translation, the report-84 entry),
  `conntrack-unreplied`, `dhcp-to-vip` (DHCP to a LAN VIP of an HA node, R-DHCP-15: a relay is a defect, a client is information) and `inbound-not-forwarded` (a
  new inbound TCP connection on the WAN never seen on a LAN, pointing at the port forward). Alternative: none of these, only the packet findings.

## Recommendation

K1 and H1: the entry is what tells a leaked flow from a routed one, and the `capture` scope already sees the same flow's packets.

## Decision

Not decided.

## Actions

- [x] Built provisionally (R-AI-12 items 5 to 7, R-AI-13).
- [ ] The owner's answer; then drop "provisional" from the spec text.
