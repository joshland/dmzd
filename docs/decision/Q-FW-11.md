---
id: Q-FW-11
title: "What does the hold ruleset admit for ssh, and with what limits?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-6 (docs/dev/REMEDIATION_PLAN.md)]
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

Owner (2026-11-10), verbatim: "q-fw-11: option c"

Both. `hold_ssh` defaults to `lan`; `hold_ssh: all` stays for an admin who reaches the box only from the WAN. Whatever ssh the hold admits from the WAN side (WAN, 6in4 tunnel, shared-WAN underlay) carries the R-SEC-15 per-source meter (10 a minute, burst 5). The hold's ICMP and ICMPv6 limits become per source, and ND is accepted only with hop-limit 255. The change is to R-FW-6 and the hold requirements (R-FW-5 to R-FW-8); every golden hold file changes, with a DEVIATIONS row citing this id.

## Actions

- [x] The owner picks (option C, 2026-11-10).
- [x] Spec: R-FW-6 (default) and the hold requirements (R-FW-5 to R-FW-8) amended (R-FW-5, R-FW-6; R-FW-7/8 unchanged; 1.33.2).
- [ ] Golden hold file changed for every example (the 16 `reference/golden/*/etc__dmz__nftables.hold`: DENIED by the permission layer when attempted in bulk; the renderer is changed and the DEVIATIONS row is written, the golden copy is still to do; also `reference/gateway.schema.json` default `all` -> `lan`); a DEVIATIONS row with this id (done).
- [ ] Rig: the boot-in-hold block (runs 80, 82) repeated. Rig proof pending: tests/rig/suite_e.py C3.hold.* text updated; no new rig block written (WAN-side ssh closed in hold needs a WAN-side client).
