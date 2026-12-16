---
id: Q-WEB-17
title: "Site-to-site VPN from the page: WireGuard sites and IPsec tunnels"
status: decided
raised: 2026-12-16
decided: 2026-12-16
decider: owner
blocks: []
spec: [spec/api.md]
related: [Q-WEB-14, Q-WEB-16, Q-VPN-2, Q-SEC-4]
superseded_by:
kind:
---

# Q-WEB-17: Site-to-site VPN from the page

Decision: The VPN tab adds, edits and removes WireGuard sites and pre-shared-key IPsec tunnels; a new site starts with our LANs allowed to it and the site denied into them; an IPsec key is generated in the browser or pasted.

## Question

Owner (2026-12-16), verbatim: "for the UI, VPN covers road warrior, which is great.  I also need to setup Site to Site VPN setup for Wireguard and IPsec."

## Context

- WireGuard sites exist: a peer with `remote_prefixes` (R-CFG-26), made by `dmzctl vpn site add` (R-CLI-32, R-VPN-29) in a tunnel of its own in namespace `s2s`; the other end's settings are `vpn site show NAME --remote` (R-CLI-33).
- IPsec tunnels exist: `ipsec.tunnels` (R-IPSEC-3), with a PSK file or certificate files under `/etc/dmz/ipsec` (R-IPSEC-11), and `inbound`/`outbound` policies.
- A tunnel's policy defaults to deny both ways (R-CFG-27). A secret is written only by a web user of role admin (Q-WEB-16 point 1) and is never shown back (R-SEC-42).
- An IPsec PSK reaches strongSwan when the apply installs the secrets file (R-IPSEC-11), so a key written after the tunnel is applied needs a further apply.

## Options and answers

Asked in the session as choices, each with a recommendation; the owner's picks:

1. A new site's traffic: **our LANs out, the site denied in** (recommended); the others were both ways allowed, and both ways denied. The page has one allow/deny choice per direction; policy rules stay in dmzctl and YAML.
2. The IPsec key: **generate or paste** (recommended): the browser generates a strong key and shows it once, or the user pastes the other side's; paste only was the other.
3. What the page edits: **PSK and static routes** (recommended): WireGuard sites and PSK IPsec tunnels are added, edited and removed; certificate IPsec tunnels, BGP sites and policy rules are shown and changed with dmzctl. The others were adding certificate paths, and adding BGP sites.

## Decision

As the answers above. In plain words:

- The VPN tab gets a Sites part listing the WireGuard sites and the IPsec tunnels, each with its remote networks, the other end's address, and two choices: from our LANs to the site (allow, the default of a new site) and from the site to our LANs (deny, the default).
- A WireGuard site is added by the box as `vpn site add` does (its own tunnel, address and port), from the site's name, its public key, its endpoint (optional) and its networks. The page then shows what the other end must configure, as `vpn site show --remote` does.
- An IPsec tunnel is added from its name, the peer's address, its networks and ours (our LANs by default), and a key generated in the browser or pasted. Only a web admin adds one, because the box stores the key in `/etc/dmz/ipsec/NAME.psk` before it plans the change, so the first apply already uses it.

## Actions

- [x] Spec and build: the Sites part of the VPN tab (R-API-32, R-API-33; on `ui-dev`, a2d6c9aa; not yet brought up against a real remote peer).
