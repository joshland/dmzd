---
id: Q-FEAT-3
title: "LAN IPv6: the admin chooses whether and from where (provider with NAT66, or the HE tunnel)"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/07-ipv6.md, formula:docs/spec/04-firewall.md, formula:docs/spec/17-not-built.md]
related: [Q-VAL-4, Q-V6-1, Q-V6-2]
superseded_by:
---

# Q-FEAT-3: LAN IPv6: the admin chooses whether and from where (provider with NAT66, or the HE tunnel)

## Question

How does the admin choose whether the LAN gets IPv6, and its source: the provider's IPv6 (SLAAC WAN) or the HE tunnel? With the provider as source, LAN IPv6 is NATed to the provider-supplied address(es).

## Context

Raised by the owner with Q-VAL-4. Some providers give IPv6, some do not (the owner's own single-provider test does not). Today the formula routes IPv6: a LAN
has an explicit /64 (from the HE tunnel or statically), and there is no NAT66. A SLAAC WAN gives the box one address and no prefix to delegate, so the LAN cannot be routed
from it; NAT66 is the way to give the LAN provider IPv6.

Design points:
- the config shape: for example `lan.ipv6.source: tunnel | provider | static` with `ipv6: false` meaning none, per LAN zone;
- with `provider`: a ULA /64 per zone inside (RA, RDNSS as today), and masquerade on the WAN to the provider address(es); the pinholes of R-FW-27 need DNAT or are refused;
- with HA: each node's SLAAC address differs, so a failover changes the NAT66 source and breaks sessions (as IPv4 masquerade does without a VIP); conntrackd sync does
  not help;
- with `tunnel`: today's routed behaviour, unchanged;
- prefix delegation (DHCPv6-PD, not built) would later make `provider` routable without NAT.

**What providers standardly do (2026-10-27 explanation).** The standard for a home or small-office router is RFC 7084 ("Basic Requirements for IPv6
Customer Edge Routers"). On the WAN it gets its **own** address by SLAAC or DHCPv6, and it gets the **LAN prefixes** by **DHCPv6 prefix delegation** (IA_PD, RFC 8415).
The provider delegates a prefix (RFC 6177 and RIPE-690 recommend a /48 or a /56; /56 and /60 are common, a single /64 happens), and the router carves one /64 per LAN
from it. That is routed IPv6, with no NAT, like the HE tunnel. SLAAC on the WAN alone is only the router's own address; it is not meant to be extended to the LAN.

What a router can see on the WAN, and what it means:
- The router advertisement's flags: `A` (take a SLAAC address), `M` (addresses by DHCPv6), `O` (other settings by DHCPv6). The PD request is made either way.
- A PD answer with a prefix: the standard case. Its size decides how many LAN zones can get a /64.
- No PD answer, only a /64 on the WAN link: common on mobile (LTE/5G) links. RFC 7278 lets one LAN share that /64 (ND proxy); there is no standard for several LANs.
- No IPv6 at all: the owner's own test provider. HE (or nothing) is the only way.

What is **not** standard: NAT66 (masquerading IPv6) has no RFC; it works in nftables but breaks end-to-end reachability. NPTv6 (RFC 6296, experimental) translates a
whole prefix 1:1, so it needs a prefix, not a single address.

Things that bite: a delegated prefix can change on reconnect, so the LANs renumber (RFC 9096 says how a router should deprecate the old prefix in its RAs); the PD is bound to
the router's DHCPv6 DUID, so on a shared WAN (one MAC, HA) the DUID must move with the WAN like the IPv4 lease does; PPPoE gives only a link-local address and PD on top.

dhcpcd (already used on the shared WAN) and systemd-networkd both implement PD and assign /64s to LAN interfaces, so the stack is in place.

## Recommendation

`ipv6` per LAN zone: `none`, `tunnel` (HE, as built) or `provider`. `provider` means: request PD (with a size hint, /56), give each zone a /64 at a stable
index (the Q-DHCP-1 idea), and follow prefix changes per RFC 9096. When the provider gives no PD, the admin chooses the fallback explicitly: `nat66` (ULA inside, masquerade
to the WAN address; marked non-standard) or `none`. A `dmzctl ipv6 probe` reports what the provider offers (RA flags, PD size) before the admin chooses. Tier: Core
(the former platform spec already lists DHCPv6 and PD for the first release); NAT66 with HA after a rig test.

## Decision

Owner (2026-10-27), verbatim: "HE is obvious, provider is less so - since I don't know what th provider will provide. Do you know what standardized behavior exists?"

Explanation of the standard provider behaviour added above (2026-10-27); awaiting the owner.

Owner (2026-10-27), verbatim: "your ideas are solid."

The recommendation above is the decision: per LAN zone `none`, `tunnel` (HE) or `provider`; `provider` = DHCPv6 prefix delegation with a /56 hint, a /64 per zone at a stable index, renumbering per RFC 9096; without PD an explicit admin fallback `nat66` (ULA + masquerade, marked non-standard) or `none`; `dmzctl ipv6 probe`. Tier Core; NAT66 with HA after a rig test.

## Actions

- [ ] Schema v2: the `ipv6` source key per zone (v1 keeps today's keys)
- [ ] Spec 07: requirements when the work starts; the shared-WAN DUID handling with 11.13 item 3
- [x] the former platform spec's not-built list updated (2026-10-27)
