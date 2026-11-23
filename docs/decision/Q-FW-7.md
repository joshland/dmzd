---
id: Q-FW-7
title: "explain and the nft rules: the NAT line, and R-VPN-26 case 1 in the renderer"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md R-VPN-21, formula:R-VPN-26]
related: [Q-FW-4]
superseded_by:
---

# Q-FW-7: explain and the nft rules: the NAT line, and R-VPN-26 case 1 in the renderer

## Question

Two differences between the formula's `explain` and its nft rules remain. (1) `explain` prints a NAT line for any allowed flow to a public address (for example via `permit 8.8.8.0/24`), while the rules NAT only a unit with a `permit internet` rule (R-VPN-21). dmzd's explain follows the rules. (2) R-VPN-26 case 1: a `permit <cidr>` whose destination is in another tunnel's subnet is accepted by the rules without the inbound check; dmzd's explain says what the rules do (Q-FW-4), and the renderer still follows the formula and the goldens. What should the renderer do?

## Recommendation

Keep the renderer as the reference through parity (the goldens are the proof), then change it in dmzd, so that explain and the rules agree for a reason, and log the deviation. The formula is to be superseded by dmzd, so a formula change first is not needed.

## Decision

Owner (2026-10-27), verbatim: "Eventually, dmz-formula will be superseded here, so log a deviation and keep your preferred handling."

(1) is a deviation: explain prints no NAT line without an internet rule. (2) The renderer follows the reference until parity is proven on the rig; afterwards dmzd changes it (case 1 goes through the inbound check) and logs the deviation. A change to the formula is not required first (it supersedes Q-PAR-1 for this point).

Confirmed by the owner (2026-10-27), verbatim: "NAT: recommendations accepted. Ensure that we log this for the future change once we approve dmzd".

## Actions

- [x] docs/dev/DEVIATIONS.md: the NAT line (with Q-FW-4)
- [x] (done 2026-11-13, owner "yes"; TestVPNPermitCidr_RVPN26_Case1; no golden changed, no example has the case) **After dmzd is approved (parity proven on the rig, T13):** change the renderer so that a `permit <cidr>` into another tunnel's subnet goes through the inbound check; update the firewall goldens and the vpn goldens; add the deviation row for Q-FW-7 (R-VPN-26 case 1) in docs/dev/DEVIATIONS.md. Tracked in docs/dev/PLAN.md "After parity".
- [x] Owner confirmed the recommendations on 2026-10-27 ("NAT: recommendations accepted. Ensure that we log this for the future change once we approve dmzd")
