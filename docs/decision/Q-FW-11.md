---
id: Q-FW-11
title: "What does the hold ruleset admit for ssh, and with what limits?"
status: open
raised: 2026-11-09
decided:
decider: owner
blocks: [S-6 (docs/REMEDIATION_PLAN.md)]
spec: [firewall.md, security.md]
related: [Q-FW-1, Q-FW-2]
superseded_by:
---

# Q-FW-11: What does the hold ruleset admit for ssh, and with what limits?

## Question

The hold ruleset is what the box runs from the first apply step and at every boot until the main ruleset loads, and indefinitely when the main ruleset fails
(R-SEC-10). By default (`hold_ssh: all`, R-FW-6) it admits ssh from every interface, including the WAN, with no per-source meter. Should the default change,
or should the hold carry the meters (review item S-6)?

## Context

- Golden `etc__dmz__nftables.hold`: a bare `tcp dport 22 accept` on every interface. The main ruleset meters new WAN ssh per source (10 a minute, burst 5,
  R-SEC-15); the hold does not.
- The hold's ICMP and ND limits are global, not per source: a WAN flood can use up the shared ICMPv6 budget and starve neighbour discovery on the LAN.
- `hold_ssh: all` exists so that an admin who reaches the box only from the WAN (a remote VPS-style box, a first install over the WAN) is not locked out
  while the box is in hold.

## Options

- A. **Default `lan`.** WAN ssh in hold only when the admin sets `hold_ssh: all`. Safe by default; a WAN-only admin must set it. Changes every golden hold file.
- B. **Keep `all`, add the limits.** The hold carries the R-SEC-15 per-source ssh meter on the WAN side and per-source ICMP/ICMPv6 limits; ND accepted only with
  hop-limit 255. Nobody is locked out; WAN ssh stays reachable but metered.
- C. **Both:** default `lan`, and whichever ssh the hold admits from the WAN side is metered, with the per-source ICMP/ND limits always.

## Recommendation

C. A box in hold is a box in trouble, and that is when an exposed, unmetered sshd matters most. The meter costs nothing when the admin needs WAN access, and
`hold_ssh: all` remains for the case that needs it. The lock-out guard (R-FW-38) still requires a LAN zone with ssh, so the default does not lock a valid config out.

## Decision

Not decided.

## Actions

- [ ] The owner picks A, B or C.
- [ ] Spec: R-FW-6 (default) and the hold requirements (R-FW-5 to R-FW-8) amended.
- [ ] Golden hold file changed for every example; a DEVIATIONS row with this id.
- [ ] Rig: the boot-in-hold block (runs 80, 82) repeated.
