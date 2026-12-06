---
id: Q-DHCP-3
title: "Kea and the VIP: should Kea bind the VIP(s), on several interfaces, and should ip_nonlocal_bind be on by default?"
status: superseded
raised: 2026-11-15
decided: 2026-11-15
decider: owner
blocks: [R-DHCP-10 relay target, HA relays]
spec: [dhcp.md, ha.md, network.md, config.md]
related: [Q-DHCP-2, Q-HA-14]
superseded_by: Q-DHCP-4
---

# Q-DHCP-3: Kea and the VIP: should Kea bind the VIP(s), on several interfaces, and should ip_nonlocal_bind be on by default?

> **Superseded** (decision audit 2026-12-05) by [Q-DHCP-4](../Q-DHCP-4.md): K2 was tried before it was built and does not work with Kea's raw sockets; Q-DHCP-4 decided that K2 is not built. The record is kept as history; its open actions are void.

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
- **Existing rules this touches:** R-HA-14 renders `net.ipv4.ip_nonlocal_bind = 0` and `net.ipv6.ip_nonlocal_bind = 0` explicitly (R-SEC-17, was SR-017: nothing binds a VIP globally), and dnsdist was built to answer from the address the
  query came to precisely so that no `ip_nonlocal_bind` is needed (dns.md, verified on the rig as B.N1.no-nonlocal and B.N2.vip). A default of 1 reverses both.

**Provenance of the `= 0` rule (checked 2026-11-15):** no decision record exists for it. R-SEC-17 (security.md:85) is the formula's old SR-017, migrated; the sysctl renderer carried it from the first dmzd commits (2026-10-27).
It is an inherited default, not an owner decision, and the DNS design (wildcard bind) was made to fit it. Reversing it is an ordinary spec change.

## Options

- **A. Owner's preference.** Kea binds the VIP of each served zone by default (an address key per interface, several interfaces), and `ip_nonlocal_bind = 1` is the default with HA. Cost: reverses R-HA-14 and R-SEC-17 for every service on the box;
  changes the goldens of every HA example (sysctl file, Kea config); B.N1.no-nonlocal and B.V6.nonlocal become tests of the old rule and have to change.
- **B. A, with the sysctl opt-in.** Kea binds the VIP(s) by default with retry (`require-all: false`), `ip_nonlocal_bind` stays 0 unless the document sets it, and the role-change hook asks Kea to reopen its sockets so the VIP is picked up
  and dropped. Cost: a Kea reconfigure on every role change (a short DHCP gap), and not tested.
- **C. Today.** Kea on the zone's own address; relays point at both nodes. No change; the standby also receives the relayed requests and stays quiet (hot-standby).
- **D. A address key without binding the VIP by default.** The key exists (several interfaces), default is the node's own address, the VIP is opt-in per zone.

## Recommendation

B, or A if the owner accepts changing SR-017: either way the address is a per-interface key (a list, so a zone can listen on its own address and the VIP) and the VIP is on by default. I would not turn `ip_nonlocal_bind`
on silently: it is a security-relevant default, so if it is on it should be stated once in the spec (R-HA-14 changed, R-SEC-17 amended) and shown in the document. B needs a rig proof of the reopen on a role change before it is trusted.

## Decision

Owner (2026-11-15), verbatim: "vip: we can have multiple VIPs, and so we'll have to be able to specify an address for KEA, I think that we should be able to put it on multiple interfaces,my preference would be to default to non_local_bind and VIP by default"

Owner (2026-11-15), verbatim, on the principle: "We should make sane defaults.  core firewlal services will likely need to be on the primary Zone VIP, and some services should be present on node-local addresses as well to allow discreet access and control of the invididual firewalls."

Proposed default listen policy for the owner to confirm (from the spec as of 2026-11-15; each row is what is built today and what the principle would make it):

| Service | Today | Proposed default |
|---|---|---|
| Kea (DHCP) | the zone's own address only (primary), raw sockets | the zone's VIP **and** the node's own address, an address list per interface, several interfaces |
| dnsdist (DNS) | wildcard `0.0.0.0:53` (R-DNS-3): both already | unchanged |
| management API | off; unix socket; `--listen IP:PORT` on a named address, never a wildcard (R-API-3, R-API-8) | unchanged: node-local, per node (discreet control of one firewall) |
| time service (chrony) | not checked | to check: VIP and node address |
| keepalived, conntrackd, the guard | node addresses and the HA link | unchanged (node-local by nature) |

Owner (2026-11-15), verbatim, on the table: "Agreed - future services will need to considr thia, but your list is good"

So the table above is **confirmed**, and it is a standing rule for new services: each one states which addresses it listens on (the primary zone VIP for core firewall services, node-local addresses for per-node access and control) and how it behaves when the VIP is not on the node.

Owner (2026-11-15), verbatim, on the sysctl: "I want to use nonlocal_bind because otherwise HA events involve restarting services."

**Decided: option A.** With HA, `net.ipv4.ip_nonlocal_bind = 1` (and the IPv6 one) is the default, so a service can hold a socket on a VIP that is not on the node and a role change restarts nothing. R-HA-14, R-NET-7 and R-SEC-17 change from
"explicit zeros" to "explicit ones"; Kea binds the VIP(s) and the node's own address (the table above). Reason on record: HA events must not restart services.

**Risk to prove on the rig before the spec is rewritten:** Kea may check the configured `interface/address` against the addresses present at configuration time, in which case `ip_nonlocal_bind` alone does not let it start on a standby
without the VIP. Experiment first (a K9 variant that sets the sysctl and the Kea interfaces by hand); the result goes into this record. If Kea refuses, the fallback is decided with the owner, not assumed.

Earlier text, kept for the record: this was a preference and a principle, not yet a full decision: it conflicts with R-HA-14 and R-SEC-17 as written (see Context), so the record stays **needs-discussion** until the owner confirms whether the sysctl default is reversed (option A) or the VIP is bound with retry and the sysctl stays opt-in (option B).
Settled by the words: Kea gets an address key per interface and can listen on several interfaces; the VIP is the default address; core services sit on the primary zone VIP and the management ones on node-local addresses. The listen table is confirmed. Open: the sysctl default (A or B).

## Rig result (2026-11-15, runs 390 and 391, harness variant `k9-vipsetup`)

`ip_nonlocal_bind = 1` and Kea `interfaces: ["ens19/<VIP>", "ens19/<own address>"]` on both nodes of rig-1:

- **Active node (holds the VIP):** Kea started; the relayed storm pointed at the VIP passed, 2000 of 2000 leases, each in its own relay's subnet (K9, run 391).
- **Standby (no VIP):** Kea **refused to start**: `DHCP4_PARSER_FAIL ... interfaces-config: Failed to select interface: interface 'ens19' doesn't have address 192.168.17.1`
  (`DHCP4_INIT_FAIL`, exit 1, restart loop). Kea checks the configured address against the interface's present addresses when it reads the configuration, so the sysctl never gets a chance.

So the owner's reason for option A ("otherwise HA events involve restarting services") holds for services that bind a socket themselves (nothing else here was tested), but **not for Kea with an `interface/address` entry**. Options for Kea:

- **K1. Kea on the VIP with `re-detect` and a reconfigure.** `interfaces-config` `"re-detect": true` rescans interfaces on a reconfigure; the role-change hook sends Kea a `config-reload`. No process restart, but its sockets are reopened on each role change (a short gap), and the hook must run on every change. Not tested.
- **K2. The VIP stays out of Kea; the firewall maps it.** An input-path rule redirects udp dport 67 to the VIP onto the node's own address, so Kea sees a packet for its own address. No Kea change, no restart, no sysctl. The reply leaves from the node address, not the VIP (some relays check that). Not tested.
- **K3. Node addresses only, as built.** Relays point at both nodes (K9, run 377); broadcast clients need nothing. The VIP is not a DHCP address.

The sysctl decision itself (A) stands for the other services; whether it is still wanted given K2 or K3 is the owner's call.

## Decision on Kea (2026-11-15, after the rig result)

Owner (2026-11-15), verbatim: "q-dhcp-3: if you haven't implemented K2 - that is what we want to try ,but it needs to be scheduled for next release cycle.   If you have implemented it, then let's ensure we test it"

**Decided: K2**, scheduled for the **next release cycle** (not 1.37.x). K2 was not implemented as of this answer (only the K1-style rig experiment `k.vipexp` ran, which is how the Kea refusal was found), so there is nothing to test yet.
What K2 means: Kea stays on the node's own address; an input-path firewall rule redirects udp dport 67 sent to the VIP onto the node's own address, so Kea sees a packet addressed to itself. No Kea change, no restart on a role change, no sysctl for Kea.
The sysctl decision (option A, `ip_nonlocal_bind = 1` with HA) is **not changed by this answer**; K2 removes Kea as the reason for it, so whether it is still wanted for other services is to be confirmed when K2 is built.

What the build and its tests must show (next cycle):
- the rule is rendered from the typed model for a pair that serves DHCP, on the zone's VIP, in the input path (before the `dhcp` accept), and not rendered without HA or without DHCP; a golden for each HA example with DHCP; a named test that fails without it;
- the reply: Kea answers from the node's own address, not the VIP; check that a relay (dhcp-helper in K9, and a real one if one is available) accepts a reply from a different address than the one it sent to;
- rig K9 pointed at the VIP (the relay target of R-DHCP-10 returns to "the VIP"), on both rigs, 2000 of 2000;
- a role change in the middle of a relayed storm: no restart, and the standby (no VIP) does not take the redirect;
- conntrack: the redirected flow does not break the existing input rules (counters, `dmz-drop` log).
Open for the build: that a standby with no VIP simply never sees traffic for it; and whether the R-DHCP-10 text goes back to "point the relay at the VIP".

## Actions

- [x] Owner confirmed the per-service listen table (2026-11-15).
- [x] Owner chose A (2026-11-15).
- [x] Rig experiment (runs 390, 391): Kea does not start on a node without the VIP; see the result above.
- [x] Owner picked K2 (2026-11-15), for the next release cycle.
- [x] (void: superseded) Build K2 with the tests above (next cycle); confirm then whether `ip_nonlocal_bind = 1` is still wanted.
- [x] (void: superseded) A rule for new services in the spec (README or a new requirement): state the listen addresses and the no-VIP behaviour.
- [x] (void: superseded) Check chrony's binding against the table.
- [x] (void: superseded) Spec: dhcp.md (`interfaces-config`, R-DHCP-10 relay target), ha.md R-HA-14, network.md sysctl table, config.md (the address key), security.md R-SEC-17 if A.
- [x] (void: superseded) Code and goldens by the golden-change rules (test first, `make golden-update`, GOLDEN-CHANGES.md, DEVIATIONS.md).
- [x] (void: superseded) Rig: K9 pointed at the VIP; a role change with Kea bound to the VIP.

## Update 2026-11-16 (owner)

- **K2 is superseded and will not be built:** [Q-DHCP-4](../Q-DHCP-4.md) (owner: "Use 3 - we must answer consistently.  We'll just let peopel know that's required"): Kea keeps raw sockets, relays point at each node's own address.
- **`ip_nonlocal_bind` stays** (owner: "Keep ip_nonlocal_binds, we will eventually use that"), so the sysctl decision of option A stands.
- **Kea lease duplicates (report-17):** owner's view is that this is a real Kea issue, seen elsewhere, with dhcp helpers; see bug_reports/report-17.md.
