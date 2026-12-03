---
id: Q-VPN-2
title: "IPsec: shapes (single, shared-HA, VIP-HA), VTI endpoints, namespaces, and the WireGuard/IPsec rig and performance apparatus"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: []
spec: [vpn.md]
related: [Q-VPN-1, Q-HA-6, Q-V6-5, Q-FW-8]
superseded_by:
---

# Q-VPN-2: IPsec: shapes, VTI endpoints, namespaces, test and performance apparatus

Decision: IPsec goes in NEXT: route-based strongSwan, shared daemon, isolated namespaces, no policy mode, VIP-HA active/passive; active/active in NEXT-NEXT.

## Question

How IPsec site-to-site is built, in what order, and how it is tested and measured. dmzd has WireGuard only; IPsec is on no plan today (NEXT-NEXT gets a row with this record).

## Context

Owner, 2026-12-03, verbatim: "I thougth we worked out S2S IPsec logic.  We need some specific shapes.  First, we need to ahve single-node and shared-ha support, then we need go have vip-ha support.  The ideal goal is that in VIP-ha we would have an endpoint on each firewall which allowed us to configure IPsec and use it as a VTI.  I dont' know what accomodation we can make for pure Policy routing with IPsec.  We want to allow IPsec to be delivered on VIPs or on the nodes addresses, and I prefer to deliver IPsec to a network namespace which is isolated.  I am open to discussion.  The build out should include the mult-rig test apparatus over Wireguard and IPsec.  I would also like to have performance metrics for both so that we can get an impression of load, perofrmnace, and latency for all of the testing."

The earlier discussion of 2026-11-04/05 is archived (`docs/old-docs/design/future-ipsec.md`; history only). Its direction: strongSwan, route-based only (XFRM interface with `if_id`, or VTI), one shared charon with the decrypted side in a namespace (the `dmz-vpn@<namespace>` pattern, R-VPN-8), secrets by file path, a proposal allow list. Its open items were never decided. What the owner adds now: the staging (single and shared-HA first, VIP-HA second), a VTI endpoint on each node under VIP-HA, delivery on a VIP or a node address, and WireGuard and IPsec in the same rig and performance apparatus.

## Options

1. **Stack.** strongSwan only (recommended: swanctl and VICI render cleanly) or strongSwan plus Libreswan (doubles render and test work).
2. **Policy-based IPsec.** (a) Not offered: the interface is the contract, so firewall, routing and `vpn explain` treat it like `wg`. (b) Offered later as a narrow mode, a tunnel whose selectors are rendered into an XFRM interface-less policy and routed by the firewall (loses namespace isolation and `vpn explain`). Recommended: (a) now; a peer that insists on policy selectors is handled by a route-based tunnel with `0.0.0.0/0` selectors on dmzd's side where the peer allows it, else out of scope.
3. **Local endpoint.** The tunnel's local address is the node address, the VIP (VIP-HA, follows the holder), or the shared WAN address (shared-HA, follows the holder). Per tunnel key `local: node | vip | wan`.
4. **VIP-HA shape.** Each node has its own VTI endpoint and the same tunnel identity. Active/passive first: the VIP holder runs the SAs, the standby holds none and renegotiates after failover (a gap of seconds, stated in the record when decided). Alternative: both nodes bring a tunnel up, each to its own peer address, and the routing layer (BIRD, metric) chooses; double the SAs, no gap, needs a peer that accepts two.
5. **Namespace.** Owner prefers an isolated namespace. Model 1 (one charon on the host, the XFRM interface moved into the tunnel's namespace) is the recommended start, model 2 (a charon per namespace) only if tenants must not share an IKE daemon; the schema is the same for both.
6. **Test and measurement.** One apparatus for both: the multi-rig tests of WireGuard site-to-site (rig-1 and rig-sa to a far node over the rig-isp path, as phase X does today) run unchanged over IPsec; performance measures throughput, CPU, latency (ping under load), rekey and failover gap for each transport, exported as metrics (`dmz_vpn_tunnel_*{tunnel,kind}`: handshake or SA age, bytes, packets, latency) and recorded in the perf results beside the existing phases.

## Recommendation

Stage it as the owner says: (1) single-node, then shared-HA (the guard decides who holds the WAN and IKE follows it); (2) VIP-HA, active/passive, a VTI per node; (3) WireGuard and IPsec over the same multi-rig tests and perf metrics, with the tunnel metrics added for WireGuard first because they are needed either way. Options 1, 2a, 3, 5 (model 1) as recommended. Option 4 (active/passive vs dual tunnels) is the main thing to settle with the owner before the VIP-HA stage.

## Decision

Owner (2026-12-03), verbatim: "IPsec: good for now.  Proceed with your plans, but put IPsec in Next, and Put Active/Active ipsec in Next-Next.  That will require routing protocols, and we might ned to work out various testing endpoints. I plan to resist policy routing uness I have an actual user who really wants it.  I already hate IPsec, but people must use it in some places."

The recommendation stands: strongSwan only (option 1); route-based only, no policy mode until a real user needs it (2a); the local endpoint per tunnel is `node`, `vip` or `wan` (3); VIP-HA starts active/passive, a VTI per node (4); one shared charon with the tunnel in an isolated namespace (5, model 1); one rig and performance apparatus for WireGuard and IPsec, with tunnel metrics for WireGuard first (6). **NEXT** holds IPsec (staged: single-node and shared-HA, then VIP-HA active/passive). **NEXT-NEXT** holds active/active IPsec, which needs routing protocols and test endpoints to be worked out.

**Stack, confirmed (owner, 2026-12-03), verbatim:** "strongSwan - arch is still the mainstram base for our platform.  Once we start trying to support fedora or Centos/Alma we may revisit this.  Let's just get best best possible feature for the time being with the least amount of special cases."

strongSwan stays the only stack. Libreswan (the RHEL-family default) is revisited only when Fedora, CentOS or Alma support starts (docs/dev/FEDORA-PLAN.md). Alternatives surveyed on 2026-12-03: Libreswan (maintained, awkward to render), racoon and Openswan (dead), OpenIKED (a niche Linux port), bare kernel XFRM (the data plane, no key management).

## Actions

- [x] NEXT and NEXT-NEXT rows (docs/dev/NEXT-RELEASE.md, 2026-12-03).
- [ ] Spec: `vpn.md` IPsec requirements, config keys (schema 2 is dmzd's own and generated, no owner patch), alerts, metrics.
- [ ] Tunnel metrics for WireGuard (the namespaced gap) before IPsec ships.
- [ ] Rig apparatus and perf phases for both transports.
