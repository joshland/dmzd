---
id: Q-FW-19
title: "A configured tunnel network never leaves through the WAN: drop it in the forward chain instead of masquerading it while a tunnel route is missing?"
status: decided
raised: 2026-12-05
decided: 2026-12-05
decider: owner
blocks: []
spec: [firewall.md R-NAT-9, R-FW-28, vpn.md R-VPN-7]
related: [Q-HA-44, Q-FW-13]
superseded_by:
kind:
---

# Q-FW-19: A configured tunnel network never leaves through the WAN: drop it in the forward chain instead of masquerading it while a tunnel route is missing?

Decision: A. The forward chain drops a configured tunnel network towards the WAN, so no masqueraded entry is ever made for it.

## Question

report-99 step 3 (rig run 1260). During an apply or a takeover there is a moment when a VPN namespace's host routes (R-VPN-7) are not yet in
place. A LAN packet to a remote site's network then follows the default route out the WAN. The forward chain accepts it
(`iifname "lan0" oifname "wan0" accept`, golden `gateway-ha-vpn`) and postrouting masquerades it (`snat ip to <WAN>`). Two things go wrong:

- private traffic that the configuration sends through an encrypted tunnel leaves unencrypted towards the ISP;
- the conntrack entry keeps that NAT after the route returns. A continuous UDP stream (voice, irtt, a game) keeps refreshing the entry, so the flow
  stays broken until it pauses for the UDP timeout. 2.1.17 stops the NAT repair from deleting tunnel flows (R-NAT-9 Routed); it does not stop a new
  entry from being made this way.

## Options

- **A. Drop it.** The forward chain gets, before `lan -> wan`, `oifname <wan group> ip daddr @tunnel_nets counter drop` (and `ip6` for v6 tunnel
  networks), where `tunnel_nets` holds every configured tunnel peer's networks. A dropped first packet is never confirmed, so no entry with NAT is
  made. The client retries, and the retry takes the tunnel once its route is back. Cost: every VPN golden's `nftables.nft` changes (a set and
  one or two rules).
- **B. Do not NAT it.** Exclude `@tunnel_nets` from the masquerade only. The packet still leaves in the clear, without NAT; the entry has no NAT
  but is bound to the WAN path until it expires. Cost: the same golden churn and a weaker result.
- **C. Order only.** Make sure the namespaces' routes are up before the main ruleset loads at every apply and takeover. Cost: hard to guarantee
  (a namespace unit can fail or restart on its own); no change to the goldens.
- **D. Leave it.** Rely on the window being short. Measured on the rig: not yet.

## Recommendation

A. It is the fail-closed rule the hold and the shared-WAN leak guards already follow (R-SW-2, R-FW-28): traffic the configuration routes into a
tunnel must never be sent out of the WAN. It removes both the leak and the stale entry, whatever the order of the apply steps.

## Decision

Owner (2026-12-05), verbatim: "q-fw-19: option A"

A new firewall requirement: before `lan -> wan`, the forward chain drops (and counts) packets towards the WAN group whose destination is in a configured tunnel peer's networks. Every VPN golden's ruleset changes.

## Actions

- [x] Spec: R-FW-45 in firewall.md; R-NAT-9 and report-99 point at it (2.1.19).
- [x] Code with the test first (TestForward_RFW45_TunnelNetworkNeverLeavesThroughTheWan), the 3 VPN goldens through the harness, golden review (2.1.19).
- [x] Rig: the failover suite shows no masqueraded entry towards a site network during a takeover (run 1337 on 2.1.36, phase F: `tunnel_leak` and `nat_leak` counted 0 packets on hosta, hostb, hostc, sa-a and sa-b across the manual failovers; every irtt stream through the tunnels survived).
