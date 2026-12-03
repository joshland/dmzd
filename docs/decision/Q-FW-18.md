---
id: Q-FW-18
title: "Who may reach ssh while the hold is in force: the LAN and the HA link from private ranges, the WAN only by a flag, and a strict mode"
status: open
raised: 2026-12-03
decided:
decider: owner
blocks: []
spec: [spec/firewall.md, spec/security.md]
related: [Q-FW-11, Q-FW-2, Q-FW-17, Q-APPLY-6]
superseded_by:
---

# Q-FW-18: Who may reach ssh while the hold is in force

Decision: Not decided.

## Question

Owner (2026-12-03), verbatim, on Q-FW-11: "q-fw-11: default to lan, and probably ha.  Wan if the admin sets the flag.  We also need to consider this with takeover and provisioning.  On the lan, we should accept from and RFC1918 address range for ssh. for the HA interface, I am less certain.  If wan port is enabled, it should be metered and limited.  We may also want to make a secured flag for the hold - in this mode, it will accept from local subnets only during the hold.  Default to permissive, but allow the admin to set strict."

## Context (what is built, from Q-FW-11 and R-FW-5, R-FW-6)

- `firewall.hold_ssh` is `lan` (default), `all` or `none`. `lan` renders `iifname != <wan group> tcp dport 22 accept`: ssh from **any source** on every interface that is not the WAN group, so the HA link and a VLAN or a bond are already covered, whatever their address.
- `all` adds the WAN group, metered per source first (10 a minute, burst 5, R-SEC-15), so "metered" is already true of WAN ssh in the hold. There is no ceiling across sources.
- Takeover and provisioning: `preflight.go` reads the address the admin's ssh session arrives on; if it arrives on the WAN it says FIX and the drafts (`discover.go`, `fasttakeover.go`) write `hold_ssh: all`. A session on a non-WAN interface is accepted without looking at its source address.

## Reading of the owner's note (to confirm)

1. The default stays `lan`, and the HA link is in it (it already is).
2. WAN ssh in the hold only when the admin sets `hold_ssh: all` (the flag), metered (already) and limited.
3. On the LAN side the hold admits ssh from private ranges rather than from any source: IPv4 RFC 1918 (10/8, 172.16/12, 192.168/16), and for IPv6 the unique-local range fc00::/7 and link-local fe80::/10.
4. A new switch for the hold, `firewall.hold_strict` (default false, permissive): permissive is the rule in 3; **strict** admits ssh only from the box's own configured subnets (the zone networks and the HA link network) while the hold is in force.

## Questions for the owner

1. Is the reading above right, in particular that the private-range rule applies to the hold and the main ruleset's `ssh` service keeps its own rule (zone client networks, R-FW-1x)? Or should the main ruleset use the private ranges too?
2. Does "RFC1918" include CGNAT (100.64/10) and the IPv6 ranges above? A lab on public addresses on its LAN would otherwise be locked out of the hold; I recommend the three RFC 1918 blocks, 100.64/10, fc00::/7 and fe80::/10, and that the takeover preflight check the session's source address against the rule and say FIX if it falls outside.
3. The HA interface. I recommend: ssh on the HA link only from the peer's link address (the /30, or the link-local pair), in both modes, because the peer is the only host there; and nothing from the private ranges. Or leave it with the LAN, as now?
4. "Metered and limited" on the WAN: the per-source meter exists. Add a global ceiling on new WAN ssh connections (for instance 60 a minute)? It stops many-source floods but lets a flood starve the admin's own login (the starvation Q-FW-11 removed from ICMP). I recommend no global ceiling.
5. Strict mode: which subnets are "local" in a hold written at boot, before an apply has resolved anything? They come from the applied config, so they are always known after the first apply. During a **first apply** (takeover, provisioning) there is no previous config; I recommend strict is ignored (permissive rules) until a config has been applied once, and the doctor says so.
6. The name: `firewall.hold_strict: true|false`, or `hold_ssh` gaining values (`lan-strict`)? A separate boolean keeps the existing enum intact.

## Options

- A. Only the strict flag: the hold's `lan` stays "any non-WAN source" and `hold_strict` narrows it to the local subnets.
- B. The reading above: private ranges by default, strict narrows to the local subnets, the HA link by the peer address, WAN by the flag.
- C. B and the main ruleset's LAN ssh also limited to the private ranges.

## Recommendation

B. It narrows the default by a rule that cannot lock out a valid takeover (the preflight checks the source address), keeps the WAN closed unless asked, and gives the admin who wants the tightest hold one switch. Every golden hold file changes (the `lan` rule gains a source set); DEVIATIONS and GOLDEN-CHANGES rows follow, and the golden files go through the golden harness as a patch for the owner's `reference/` rules.

## Decision

Not decided.

## Actions

- [ ] Owner answers the six questions and picks an option.
- [ ] Spec: R-FW-6 amended (source sets, HA link, strict), R-SEC-15 unchanged; config.md `hold_strict`; takeover preflight checks the source address.
- [ ] Renderer, validator, goldens (all hold files), tests (`TestHold_RFW6_...`), rig: boot-in-hold from a private and a public source, and strict.
