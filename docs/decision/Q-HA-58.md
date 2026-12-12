---
id: Q-HA-58
title: "split-ha: how does node.yml name a live zone's network when the node has no IPv4 address there?"
status: decided
raised: 2026-12-11
decided: 2026-12-11
decider: owner
blocks: [R-SPLIT-1, R-SPLIT-2]
spec: [spec/split-ha.md, spec/config.md]
related: [Q-HA-49, Q-HA-51, Q-HA-48]
superseded_by:
kind:
---

# Q-HA-58: split-ha: how does node.yml name a live zone's network when the node has no IPv4 address there?

Decision: B: in split mode a live zone and the WAN name a `network`, never an `address`; `address` is refused with split and `network` without it.

## Question

[Q-HA-49](Q-HA-49.md) takes the node's own IPv4 address off every live interface in split mode: the only IPv4 there is the slices' VIPs. Today
`lan.address` and `wan.address` are both the node's address **and** the only place the zone's network is stated (`10.30.0.1/24` gives
`10.30.0.0/24`). Step 1 of [dev/SPLIT-HA-ROUND1.md](../dev/SPLIT-HA-ROUND1.md) needs the document form before validation and rendering can be
written.

## Context

About ten renderers read the node address as the zone's **service address**: the firewall's to-local matches, Kea (subnet, server identifier),
dnsdist and chrony listeners, conntrackd's ignore list, BIRD, the routing and hold files (`internal/render`, firewall.go and kea.go the most).
In split mode the service address becomes the slice's VIP (Kea already hands each client its slice's VIP as router, DNS and NTP server, R-SPLIT-3),
and listeners must accept on VIPs that come and go (bind with `IP_FREEBIND`, or the wildcard). That part follows from Q-HA-49 whichever form is
chosen here.

## Options

- **A. `address` takes the network in split mode** (`lan.address: 10.30.0.0/24`, `wan.address: 203.0.113.0/29`): no new key; a host address there
  is refused with split. Cost: one key means two things depending on `ha.mode`.
- **B. A `network` key replaces `address` in split mode** (`lan.network: 10.30.0.0/24`, `wan.network: 203.0.113.0/29`; `address` refused with
  split, `network` refused without it). Cost: one schema key per zone and the WAN; reads plainly.
- **C. Keep `address` as written today and render it nowhere** in split mode. Cost: the document shows an address the box never has.

## Recommendation

B: the admin reads what the box will have (a network, no address), and validation can say exactly what is wrong ("split mode: lan0 has a network,
not an address"). A saves a key at the price of a meaning that changes with the mode; C misleads.

## Decision

Owner (2026-12-11), verbatim: "q-ha-58: option b."

B. In split mode `lan[].network` and `wan.network` name the live networks (`10.30.0.0/24`, `203.0.113.0/29`); `address` is refused there with
split, and `network` is refused without it. The service address of a zone is each slice's VIP; listeners accept on VIPs that come and go.

## Actions

- [x] The owner's choice: B.
- [ ] Schema, config and validation (R-SPLIT-1, R-SPLIT-2; new R-SPLIT-12).
- [ ] The split testdata documents and their goldens rewritten to the form.
