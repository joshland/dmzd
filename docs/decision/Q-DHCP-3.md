---
id: Q-DHCP-3
title: "Kea and the VIP: should Kea bind the VIP(s), on several interfaces, and should ip_nonlocal_bind be on by default?"
status: needs-discussion
raised: 2026-11-15
decided:
decider: owner
blocks: [R-DHCP-10 relay target, HA relays]
spec: [dhcp.md, ha.md, network.md, config.md]
related: [Q-DHCP-2, Q-HA-14]
superseded_by:
---

# Q-DHCP-3: Kea and the VIP: should Kea bind the VIP(s), on several interfaces, and should ip_nonlocal_bind be on by default?

## Question

A relay can only be pointed at the nodes' own addresses today, because Kea's udp socket on port 67 is bound to the interface's primary address and the VIP is added later by
keepalived (rig run 375: the relayed unicast to the VIP reached `ens19`, Kea counted no packet; run 377: pointed at both nodes' own addresses, 2000 of 2000 relayed clients leased).
Should Kea bind the VIP(s) itself, and how?

## Context

- A pair can have several VIPs, one per zone, so the Kea address has to be given per interface, and Kea has to be able to listen on several interfaces.
- Kea can bind a given address (`"interfaces": ["ens19/192.168.17.1"]`). If the address is not there when Kea opens its sockets the open fails; `service-sockets-require-all: false` plus
  `service-sockets-max-retries` / `service-sockets-retry-wait-time` (rendered today: 20 x 5000 ms) make Kea start without it and retry. As far as known, the retries run at start and reconfigure only, not when an address
  appears or goes later (a role change). Not tested on the rig.
- `net.ipv4.ip_nonlocal_bind = 1` lets any process bind an address that is not on the box yet. It is stack-wide.
- **Existing rules this touches:** R-HA-14 renders `net.ipv4.ip_nonlocal_bind = 0` and `net.ipv6.ip_nonlocal_bind = 0` explicitly (SR-017: nothing binds a VIP globally), and dnsdist was built to answer from the address the
  query came to precisely so that no `ip_nonlocal_bind` is needed (dns.md, verified on the rig as B.N1.no-nonlocal and B.N2.vip). A default of 1 reverses both.

## Options

- **A. Owner's preference.** Kea binds the VIP of each served zone by default (an address key per interface, several interfaces), and `ip_nonlocal_bind = 1` is the default with HA. Cost: reverses R-HA-14 and SR-017 for every service on the box;
  changes the goldens of every HA example (sysctl file, Kea config); B.N1.no-nonlocal and B.V6.nonlocal become tests of the old rule and have to change.
- **B. A, with the sysctl opt-in.** Kea binds the VIP(s) by default with retry (`require-all: false`), `ip_nonlocal_bind` stays 0 unless the document sets it, and the role-change hook asks Kea to reopen its sockets so the VIP is picked up
  and dropped. Cost: a Kea reconfigure on every role change (a short DHCP gap), and not tested.
- **C. Today.** Kea on the zone's own address; relays point at both nodes. No change; the standby also receives the relayed requests and stays quiet (hot-standby).
- **D. A address key without binding the VIP by default.** The key exists (several interfaces), default is the node's own address, the VIP is opt-in per zone.

## Recommendation

B, or A if the owner accepts changing SR-017: either way the address is a per-interface key (a list, so a zone can listen on its own address and the VIP) and the VIP is on by default. I would not turn `ip_nonlocal_bind`
on silently: it is a security-relevant default, so if it is on it should be stated once in the spec (R-HA-14 changed, SR-017 amended) and shown in the document. B needs a rig proof of the reopen on a role change before it is trusted.

## Decision

Owner (2026-11-15), verbatim: "vip: we can have multiple VIPs, and so we'll have to be able to specify an address for KEA, I think that we should be able to put it on multiple interfaces,my preference would be to default to non_local_bind and VIP by default"

This is a preference, not yet a decision: it conflicts with R-HA-14 and SR-017 as written (see Context), so the record stays **needs-discussion** until the owner confirms that option A (the sysctl default reversed) is meant.
Settled by the words: Kea gets an address key per interface and can listen on several interfaces; the VIP is the default address. Open: the sysctl default.

## Actions

- [ ] Owner confirms A (reverse R-HA-14 / SR-017) or B (VIP by default, sysctl opt-in).
- [ ] Spec: dhcp.md (`interfaces-config`, R-DHCP-10 relay target), ha.md R-HA-14, network.md sysctl table, config.md (the address key), security.md SR-017 if A.
- [ ] Code and goldens by the golden-change rules (test first, `make golden-update`, GOLDEN-CHANGES.md, DEVIATIONS.md).
- [ ] Rig: K9 pointed at the VIP; a role change with Kea bound to the VIP.
