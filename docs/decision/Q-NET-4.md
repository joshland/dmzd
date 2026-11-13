---
id: Q-NET-4
title: "dmzctl doctor MTU checks: what it probes, and which internet target is safe"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [F-13]
spec: [docs/spec/ha.md, docs/spec/alerts.md]
related: [Q-NET-1]
superseded_by:
---

# Q-NET-4: dmzctl doctor MTU checks: what it probes, and which internet target is safe

## Question

Owner, 2026-11-13: "We should make a dmzctl doctor which attempts to validate MTU on all interfaces, it should test the links, the tunnels, and other mechanism used for testing. It should determine MTU operations, etc. We need a safe target to ping on the internet, if that exists."

What does the check probe, and is there a safe default target on the internet (one dmzd may ping without the owner naming it)?

## Context

Rig runs 243 and 248: a LAN client's TLS handshake to the box hung because the rig NICs ran MTU 9100 while the path carried less (suspected, to be confirmed by the 1500-MTU rig). dmzd has no check for it today. `dmzctl doctor` (internal/ctl/doctor) already runs local and peer checks; there is no MTU finding.

## Options

Probes that never leave the owner's own network (always safe, no decision needed):
- Link MTU of every interface from the kernel, against the config: a zone's clients, VLAN parent minus tag, WireGuard (underlay MTU minus 60 IPv4 or 80 IPv6), 6in4 (1480 default), the HA link and the admin overlay, and a missing MSS clamp on a forwarding path with unequal MTUs.
- A DF ping sweep (binary search, 576 to the link MTU) to our own endpoints: the LAN's DHCP clients that answer, the HA peer, each tunnel's far-end inner address, each overlay peer, the WAN gateway (the first hop).

The internet target, three choices:
- **A. None by default; the owner names one** (`doctor.mtu_target`, off when absent). The WAN-side check stops at the first hop (the WAN gateway or the DHCP-learned router). Safest; the end-to-end path MTU is unchecked unless configured.
- **B. A well-known anycast resolver as the built-in default** (1.1.1.1, 9.9.9.9 or 8.8.8.8 answer ICMP echo today; dmzd does not promise it). One small, rare outbound probe from the box's WAN address to a third party the owner did not pick. Not verified from this machine: the rig WAN has to be tried.
- **C. Local-only path MTU**: read the kernel's path MTU cache (`ip route get`, `tracepath` to a destination the box already talks to, such as the configured DNS upstream or the WireGuard endpoint). No new third party, but only destinations already in use, and only after traffic has populated the cache.

## Recommendation

The local probes always. For the internet, **A with C as the fallback**: probe the configured DNS upstreams and tunnel endpoints (destinations the box already uses), and ping the first hop; a third-party target only when the owner sets `doctor.mtu_target`, with `1.1.1.1` and `9.9.9.9` named as examples in the docs. On the rig the target is `clic` (the WAN-side simulator), so the rig needs no internet.

## Decision

Owner (2026-11-13), verbatim: "q-net-4: we should suggest 8.8.8.8 and 1.1.1.1"

Read as option A with the owner's two suggestions: nothing third-party is pinged by default. `dmzctl doctor` suggests `8.8.8.8` and `1.1.1.1` as the internet MTU targets when `doctor.mtu_target` is not set (in its output and in the docs), and probes one only when the owner names it. Without a target the WAN side is checked to the first hop, then through destinations the box already uses (option C: DNS upstreams, tunnel endpoints, the kernel's path-MTU cache). The local probes (links, tunnels, HA link, overlay, DF ping sweeps to our own endpoints) always run. Rig: the target is `clic`. If the owner meant a built-in default (option B), this is the line to change.

## Actions

- [ ] Requirement(s) in a spec file (doctor/alerts), finding ids and an alert for an MTU mismatch.
- [ ] The probes and their unit tests; `doctor.mtu_target` in the schema (the owner's file).
- [ ] A rig phase: 1500-MTU LAN, then a 9000-byte LAN (F-13).
