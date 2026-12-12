---
id: Q-VPN-4
title: "IPsec stage 1: the unspecified choices (namespace, transit, outbound policy key, if_id, missing secrets)"
status: decided
raised: 2026-12-06
decided: 2026-12-11
decider: owner
blocks: [R-IPSEC-5, R-IPSEC-6, R-IPSEC-9, R-IPSEC-11]
spec: [ipsec.md, vpn.md]
related: [Q-VPN-2, Q-VPN-3]
superseded_by:
---

# Q-VPN-4: IPsec stage 1: the unspecified choices

Decision: a1, b1, c1, d, e1, f1, g1 as recommended and built, until field testing disagrees.

## Question

Building the IPsec renderer (R-IPSEC-5 to 11) meets seven points the spec leaves open. Each is cheap to change before a field unit uses IPsec.

## Options

- **a. A tunnel with no `namespace:`.** (1) one shared namespace named `ipsec` for all of them; (2) one namespace per tunnel (`<name>`). Tunnels sharing a namespace do not forward to each other (R-VPN-8).
- **b. The transit /30 of a namespace that only IPsec creates** (the config has no `transit` key for it). (1) a separate pool `10.99.254.0/24`, /30s bottom up, in order of first appearance, apart from the WireGuard pool (`10.99.255.0/24`, top down); (2) an explicit `transit:` key on the tunnel.
- **c. The tunnel-to-LAN policy key.** The schema has `inbound` only (LAN to peer). A peer reaching the LAN needs the other half. (1) `outbound: {default, rules}` beside `inbound`, the WireGuard rule vocabulary (R-VPN-16); (2) a `policy:` mapping holding both.
- **d. Names.** The XFRM interface is named exactly the tunnel name (R-IPSEC-6 allows "the allocated short name"), so every policy rule and nft set keyed on a tunnel name works unchanged. The `if_id` is a stable hash of the name (1 to 16777215), collisions refused by the validator, so reordering the file renumbers nothing.
- **e. A secret file that is missing or has the wrong mode** (R-IPSEC-4/11 say "refuse"). R-APPLY-63 (owner, 2026-12-06) keeps a missing secret a warning for a few versions: (1) follow it (a warning, and `dmzctl secret check` names the file; a mode other than 0600 root is refused by the apply at install of the file); (2) refuse at validation.

- **f. A peer given as a name.** charon resolves it; dmzd cannot, so the input rules of R-IPSEC-10 cannot name the peer. (1) accept IKE and ESP from any source for that tunnel and warn (built: R-IPSEC-24); (2) require an address (a validation error).
- **g. `weak_override`** is one string. (1) keep it (a second weak suite needs a second tunnel); (2) make it a list.

## Recommendation

a1, b1, c1, d as stated, e1, f1, g1. They keep the WireGuard machinery and its explain and firewall code as the one path.

## Decision

Owner (2026-12-11), verbatim: "q-vpn-4: recommendations good until we have real world field testing that might disagree."

The seven choices stand as built (docs/spec/ipsec.md R-IPSEC-21, R-IPSEC-22, R-IPSEC-24 and the tunnel rules). Field evidence that one of them is wrong reopens that point as a new record.

## Actions

- [x] On a decision: the spec and code already follow the recommendation; nothing differs.
