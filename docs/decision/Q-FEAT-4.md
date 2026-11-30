---
id: Q-FEAT-4
title: "An automatic WireGuard admin network between the nodes"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md, formula:docs/spec/10-ha.md, formula:docs/spec/11-shared-wan.md]
related: [Q-HA-3, Q-HA-4, Q-RIG-1, Q-APPLY-6, Q-LEASE-6]
superseded_by:
---

# Q-FEAT-4: An automatic WireGuard admin network between the nodes

## Question

The owner's proposal (2026-10-27), verbatim:

> a. make a automatic node-to-node isolated wireguard network for admin purposes.
> b. In the case that we do this, we might want to make those endpoints the actual control endpoints for the nodes, and use direct connection to redirect to those points.
> c. It might make remote administration easier in certain cases.
> d. tailscale support could be added
> e. wireguard roadwarrior support could be added as well.
> f. the wg admin network could be the "out of band" route through to the internet int he single ip case
>
> Open to criticism here.

## Context

What exists: WireGuard remote access and site tunnels with enrolment (`dmz-req1`/`dmz-resp1`), namespaces, a peer policy and `vpn explain` (08). Under HA these
tunnels terminate on the active node (the VIP), so they cannot reach a specific node. Between the nodes there is the HA link (VRRP, conntrackd, the guard's signed HTTP)
and the LAN; nothing between them is encrypted except the HMAC on the guard channel. Configuration sync and key sync between the nodes are not built (11.13 item 10, Q-HA-3).

Critique, point by point:

- **a. The overlay: good, as the pair's control plane.** One authenticated, encrypted channel for the API, configuration sync, WireGuard key sync (Q-HA-3) and the
  peer's alerts. Use IPv6 ULA addresses inside (a random /64 per pair, RFC 4193), so it never collides with the user's IPv4 LANs. Two limits:
  - **The HA signals must stay off it.** The heartbeat and the lease must see each physical path separately (R-SW-24), and an overlay hides which path failed.
    A lost WireGuard handshake can also block data for about 5 s (the retry interval), which is longer than the lease (`L` = 1 s). VRRP, conntrackd, the heartbeat and
    the lease stay native on the HA link and the LAN.
  - **WireGuard does not use two paths at once.** A peer has one endpoint at a time. To survive the loss of the HA link or the LAN, run one overlay interface per path
    (`wgadm-ha`, `wgadm-lan`), or let dmzd move the endpoint when a path fails.
- **b. Control endpoints on the overlay: yes. Redirects: no.** A redirect to an overlay address fails for any client that is not on the overlay. Better: the API listens on
  the overlay and on the LAN or management address (Q-RIG-1), and **either node proxies a request for its peer** over the overlay (`dmzctl --node b`, or the API's node
  path). The admin then talks to one address (the LAN VIP) and reaches both nodes, including a standby with no public address. Two guards: the overlay port is in the hold
  ruleset and can never be filtered by a user rule, like the management device (Q-APPLY-6); and a break-glass path stays (console, ssh on the LAN), because an apply that
  breaks the overlay must not lock the admin out. The rollback timer (Q-APPLY-1) covers most of this.
- **c. Remote administration: yes**, through e.
- **e. Roadwarriors already exist.** Do not build a second WireGuard stack: make the admin network a **tunnel role** of the existing VPN module (enrolment, policy,
  `explain`), with two differences: it terminates on **each node** (not the VIP), and its policy reaches only the nodes' control addresses. An admin laptop enrolled
  once reaches both nodes, and through the proxy (b) the standby too.
- **d. Tailscale: useful, later, optional.** Its real value is NAT traversal: administration through CGNAT, where no inbound WireGuard port is reachable. Its costs:
  a third-party control plane (unless Headscale), and `tailscaled` writes its own firewall rules and DNS settings. It must run with `--netfilter-mode=off` and
  `--accept-dns=false` so dmzd keeps the ruleset and dnsdist, and its interface is a zone like any other. A module in the Next or Later tier.
- **f. It is not out-of-band.** A route from the standby through the overlay still goes through the active node and the same WAN; it is Q-HA-4 option (a) with
  encryption. It adds: privacy on the LAN, and (over the HA-link overlay) independence from the LAN. It costs: overhead, the handshake dependency, and, over the HA link,
  bulk traffic beside the HA signals (Q-HA-4 option (b)'s risk). When the active node dies the route is gone either way. **Real** out-of-band needs a second uplink (an LTE
  modem, a second provider), which is multi-WAN (Later tier).

## Options

- Build the overlay as the pair's control plane (a, b with proxying, e as a VPN tunnel role) in the Core tier with the API; Tailscale as a later module; f as an
  implementation choice for Q-HA-4.
- Build it later, after the API exists, and use the LAN or management address for control until then.
- Do not build it; the existing VPN plus the LAN or management address is enough.

## Recommendation

The first option. The overlay is what configuration sync, key sync and a reachable standby need anyway, and it makes the pair look like one device to the admin. Keep the
HA signals native. Bootstrap the pair with the existing enrolment format (one node issues a pairing request, the other approves), and never roll back the overlay keys
(Q-APPLY-2).

## Decision

Owner (2026-10-27), verbatim: "take your recommendations."

As recommended: the admin WireGuard overlay is the pair's control plane, in the Core tier with the API. IPv6 ULA inside; one overlay per path or endpoint switching; the HA signals (VRRP, conntrackd, heartbeat, lease) stay native. The API listens on the overlay and the LAN or management address, and either node proxies requests for its peer (no redirects); the overlay port is in the hold ruleset and cannot be filtered; console and LAN ssh stay as break-glass. Admin roadwarriors are a tunnel role of the existing VPN module, terminating on each node. The pair is bootstrapped with the existing enrolment format; overlay keys are never rolled back. Tailscale is an optional module (Next or Later; `--netfilter-mode=off`, `--accept-dns=false`). Point f is one way to implement Q-HA-4.

**Follow-up (owner, 2026-11-29), verbatim:** "q-feat-4: archive the idea for now, we may revisit it, but the manual handshake is defeated by ha add.  User experience is more critical."

The pair's overlay is set up from the HA pairing (`ha add` for a new pair, `dmzctl ha peer setup` for an existing one; R-OVL-5 rewritten, Q-HA-38). The
manual handshake (`dmzctl admin`: one node requests, the other approves, in the enrolment format) and the admin roadwarriors as a tunnel role of the VPN
module are archived: neither built nor planned, may be revisited.

## Actions

- [ ] the former platform spec: the overlay in the HA and API sections
- [ ] Spec: requirements when the Core work starts (08, 10, 11, 12)
- [ ] Tier table: Tailscale module in Next or Later
