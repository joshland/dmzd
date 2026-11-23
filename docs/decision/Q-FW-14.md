---
id: Q-FW-14
title: "NAT reflection (hairpin): should a LAN client reach a port-forwarded service through the WAN address, and how"
status: decided
raised: 2026-11-17
decided: 2026-11-17
decider: owner
blocks: []
spec: [firewall.md]
related: [Q-FW-13]
superseded_by:
---

# Q-FW-14: NAT reflection (hairpin): should a LAN client reach a port-forwarded service through the WAN address, and how

## Question

Owner, 2026-11-17, verbatim (Q-FW-13): "Unsure about nat refelction."

A port forward (`port_forwards`, R-NAT-1) sends `wan_ip:port` to a host in a LAN zone. A client in a *LAN* that uses the WAN address (or a name that resolves to it) never sees the forward: the packet arrives on the LAN side, not the WAN side, so the `prerouting` rule does not match (it is written for the WAN address, and the `iifname` is the WAN). That is NAT reflection (hairpin NAT). Some firewalls offer it as a mode; it also needs a source translation so that the reply does not go straight from the server to the client, bypassing the firewall.

## Options

- **A. None (today).** No reflection rule. The answer for internal clients is split DNS: the name resolves to the server's LAN address inside (dmzd's DNS overrides, R-DNS-*). Simple, correct, nothing to explain; an application that has the WAN address hard-coded does not work from the LAN.
- **B. Per forward, explicit.** `port_forwards[].reflect: true` (or a list of zones) renders the extra `prerouting` match for LAN-side traffic and the `postrouting` masquerade for the hairpin. Off by default; each use is visible in the config and in the rendered rules.
- **C. A zone-pair NAT policy.** When the NAT policy per zone pair of Q-FW-13 exists, reflection is the policy "source zone Z reaches the forward's WAN address": the same machinery, written as a policy line. No special option.

## Recommendation

A now (nothing is rendered; the doctor or the validator could warn when a forward's name has no internal override), and C when the zone-pair policy exists: reflection then needs no new concept. B only if the owner wants it before the policy lands.

## Decision

Owner (2026-11-17), verbatim: "q-fw-14: A now, add a note for future devleopment that wes hould revisit this."

Option **A**: no reflection rule is rendered; internal clients reach a port-forwarded service through split DNS (dmzd's DNS overrides). **To revisit:** when the NAT policy per zone pair of Q-FW-13 is built, reflection should be reconsidered as one policy line (option C), and an application that hard-codes the WAN address from the LAN is the case to test. The note is also in docs/dev/NEXT-RELEASE.md (future development).

## Actions

- [x] Option A needs no code. Spec firewall.md says that no reflection is rendered and that split DNS is the answer.
- [ ] **Revisit** with the zone-pair NAT policy (Q-FW-13): option C; a rig check of a LAN client reaching the forward through the WAN address and the reply path through the firewall.
