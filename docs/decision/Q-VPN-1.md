---
id: Q-VPN-1
title: "A protocols mode for WireGuard: 0/0 on the tunnel, routes learned by BGP, unnumbered sessions, ASN plan"
status: open
raised: 2026-11-19
decider: owner
decided:
blocks: [IPv6 over WireGuard sites, routed hierarchies behind remote endpoints (Q-V6-5 part 2)]
spec: [spec/vpn.md, spec/bird.md, spec/overlay.md, spec/ipv6.md]
related: [Q-V6-4, Q-V6-5, Q-RTG-3, Q-FEAT-5]
superseded_by:
---

# Q-VPN-1: A protocols mode for WireGuard

## Question

Owner (2026-11-19): "Since the wireguard tunnels are present only in network namespaces, I also want to offer a protocols mode for wireguard - in this case, the wg tunnel passes 0/0 and learns all specific routes from elsewhere.  I think this will require additional ASN planning, but in my ideal circumstances, we would use BGP UNnumbered to negotiate the link with the remote endpoint."

## Context (what exists)

- A peer with `routing: bird` already runs BGP across the tunnel from the main namespace (R-BGP-3): IPv4 only, numbered (`neighbor <peer ip> as <bgp_asn>; multihop 2`), a per-peer import filter built from `remote_prefixes`, which are required and are also the peer's AllowedIPs (vpn.md R-VPN-4). So the routes are learned, but the tunnel's AllowedIPs are still the declared prefixes. IPv6 BGP and OSPFv3 are R-BGP-10, not built.
- WireGuard cryptokey routing: an AllowedIPs entry belongs to one peer of an interface. `0.0.0.0/0, ::/0` on one peer means every other peer of that interface gets nothing. Protocols mode is therefore one WireGuard interface (one namespace tunnel) per remote endpoint; the kernel routes then choose the interface, and BGP chooses the prefixes.
- With 0/0 the AllowedIPs no longer validate a packet's source. The firewall's per-tunnel network sets (`src_<tunnel>`, vpn.md) must come from somewhere else: the learned routes, or policy per interface instead of per network.

## Design notes

- **Unnumbered sessions.** The link needs no addressing plan: both ends of the tunnel take fixed IPv6 link-local addresses that dmzd sets (for example fe80::1 and fe80::2 on the wg interface), and BIRD runs BGP to the peer's link-local on that interface with IPv4 and IPv6 routes over one session (extended next hop, RFC 8950). dmzd controls both ends so no neighbour discovery is needed. Whether the BIRD version on Arch supports every needed keyword (`extended next hop`, `external`, interface-scoped link-local neighbours) is to be checked by `bird -p` on the rig before the spec is written.
- **ASN plan.** eBGP between sites with a private 32-bit ASN per site (4200000000 to 4294967294). Choices: declared per site (`bird.local_asn`, exists), or derived. The peer side can accept "any external AS" (`neighbor ... external`) so no per-peer `bgp_asn` has to be configured. The HA pair shares one ASN (one site). A hub-and-spoke or mesh needs the ASNs to be distinct per site, which dmzd can validate within a config but not across sites.
- **Safety.** A learned route must never override what the operator declared: import filters accept only prefixes inside an allowed set (the site's `routed:` space from Q-V6-4/5 or an explicit list per endpoint), never 0/0 from a peer unless declared, max-prefix limits, and the BGP session in the firewall input chain only from the link-local on the tunnel interface.

## Options

- A. Not now. Keep `routing: bird` as it is (IPv4, numbered, declared prefixes). Cost: no IPv6 sites, no 0/0 tunnels, no unnumbered.
- B. Build the mode in steps: (1) IPv6 and dual-stack BGP over the existing numbered scheme; (2) a `mode: protocols` per endpoint: one wg interface per endpoint with 0/0, fixed link-local, unnumbered BGP, import filters from the allowed set, the firewall sets fed from the learned routes (a decision of its own, below); (3) a per-site ASN plan with `external` peers. Each step with rig proof.
- C. B but only the endpoint-per-interface and 0/0 first, with static routes, and BGP after.

## Recommendation

B, in those steps. It builds on the internal bird that Q-RTG-3 made native and optional, it needs no WAN BGP (R-BGP-9 stays deferred), and step 1 is also what Q-V6-5 part 2 needs for IPv6 behind a tunnel.

## Open sub-questions (to settle before step 2)

1. How the firewall learns which prefixes arrive from an endpoint when AllowedIPs is 0/0: (a) policy per interface (rules by `iifname`, no network sets), (b) a set rebuilt from BIRD's accepted routes by a hook, (c) both. Recommended: (a), as it needs no moving parts.
2. Does the existing numbered `routing: bird` mode stay for hand-configured peers? Recommended: yes, `mode: protocols` is a new mode, not a replacement.
3. IPsec later: the mode is stated for "an endpoint with its own L3 interface", not for WireGuard.

## Decision

Not decided.

## Actions

- [ ] Owner decides A, B or C, and sub-questions 1 to 3.
- [ ] A spike on the rig: a bird session over fixed link-local addresses on a wg interface, extended next hop, `external`, from BIRD as packaged on Arch.
