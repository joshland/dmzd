---
id: Q-MIG-5
title: "A migrated node beside the *Sense box: its own addresses, the parallel defaults, the cutover and the difference report"
status: decided
raised: 2026-11-24
decided: 2026-11-24
decider: owner
blocks: [M3]
spec: [docs/spec/migrate.md R-MIG-15 to R-MIG-19, docs/spec/webbs.md R-WEB-66, docs/spec/ipv6.md R-HE-7]
related: [Q-WEB-6, Q-WEB-9, Q-MIG-3, Q-MIG-4]
superseded_by:
---

# Q-MIG-5: A migrated node beside the *Sense box: its own addresses, the parallel defaults, the cutover and the difference report

## Question

Owner, 2026-11-24, after the first successful bootstrap of the field unit: "we're avoiding feature creep, but this is a requirement for the field
test bootstrap. Most of the plans will include a pfSense or OPNsense migration. We also ahve a gap. No matter hwat I do, I keep ending up with
the dmzd node taking over the *sense address. I need to create an explicit way to force the new node to have different addresses. MAybe a
\"final interface configuration\" screen that highlights the addresses. Real world might require actually duplicating addresses. However, for
real migrations, there will probably be an \"in-service\" parallel deployment for testing purposes."

And: "Hurricane electric migrations might require a feature switch."

## Context

Where the *Sense addresses get through today (agent, 2026-11-24):

1. `MergeImport` (`internal/webbs/flow.go`) asks *device or import* only for a key path the step 1 draft also has. A second LAN zone, the
   CARP addresses (`ha.vip.*`) and anything else step 1 did not set come from the import unasked.
2. The R-WEB-51 "address already answers" check never refuses: `Options.Pinger` is nil, so it is always the warning (its own gap).
3. `dmzctl migrate opnsense` writes the export's addresses as they are; nothing compares them with anything.

A node beside the old box with the same addresses breaks the LAN (duplicate gateway address). Running beside it with its own addresses has
more conflicts: two DHCP servers on one LAN, CARP addresses that belong to the old box, BGP peers that do not know the new node, port forwards
on a WAN address the old box holds, and the HE update timer, which re-points the tunnel to the new node's WAN address and takes IPv6 away from
the box in service.

The cutover difference report (`tools/sensediff`, commit 62c451f) was built as an unpackaged tool the same day; the owner then made it part of
the field bootstrap ("this is a requirement for the field test bootstrap").

## Options and answers

The owner answered four questions, then two follow-ups (2026-11-24, choices quoted as selected):

| Question | Answer |
|---|---|
| How does an import declare beside or replace? | "Only a warning": no mode switch; the final interface screen highlights every address equal to a *Sense address; nothing refuses |
| What is off on a node beside the old box until the cutover? | "DHCP off, HA VIPs left out, BGP neighbours kept, flagged, Port forwards on its own WAN" |
| Where do the node's own addresses come from? | "Proposed, then confirmed (Recommended)" |
| How does the node take the *Sense addresses later? | "Command, guarded (Recommended)" |
| How is the parallel posture chosen without a switch? | "From the addresses (Recommended)" |
| A Hurricane Electric tunnel on a node beside the old box? | "Tunnel off until cutover (Recommended)" |

## Decision

1. **No mode switch.** The addresses decide. A node whose zone addresses are not the export's is *beside* the old box (parallel); a node with
   the export's addresses replaces it. Nothing refuses: a duplicated address is allowed and shown in red ("Real world might require actually
   duplicating addresses").
2. **Proposed, then confirmed.** The import proposes for each zone the next free host address (not the export's, not in a DHCP range, not a
   reservation or a static address, not answering a ping where a pinger is present). A **final interface configuration** screen lists every
   address the node will hold (zone, WAN, VIP, HA link), each beside the export's, an equal one in red as *keep (duplicate)*; the admin
   confirms the screen before the install.
3. **Parallel defaults**, shown on that screen and each changeable: DHCP off per zone (`dhcp.enabled: false`, pools and reservations kept);
   the export's CARP addresses left out of `ha.vip`; BGP neighbours kept, each flagged (the peer must add the new node's address); port forwards
   on the node's own WAN address, with the report saying which external address they answer on; the HE tunnel off.
4. **HE tunnel switch.** `wan.ipv6.tunnel.enabled` (default true): false keeps the tunnel's settings in the file and renders no tunnel and no
   update timer.
5. **`dmzctl migrate cutover --sense config.xml`**: rewrites the zone addresses to the export's (the test addresses kept as secondaries),
   turns DHCP and the tunnel on, adds the export's VIPs; refuses while an old address still answers a ping; applies with the usual
   confirm-or-roll-back window.
6. **`dmzctl migrate check --sense config.xml`**: the difference report (sense-diff) becomes a packaged subcommand of `migrate`, read-only. It
   also lists the parallel conflicts of the deployed file (a duplicated address, DHCP on beside a live old box, the tunnel on, a VIP of the old
   box). The CLI gets no new flag on `migrate opnsense`; the same address list is printed there as warnings.
7. **Freeze exception.** Items 1 to 6 are part of the field bootstrap (M3) by the owner's word above, not frozen requests.

## Consequences

Requirements: R-MIG-15 (address proposal), R-MIG-16 (parallel defaults), R-MIG-17 (`migrate check`), R-MIG-18 (`migrate cutover`),
R-MIG-19 (`migrate opnsense` prints the address list), R-WEB-66 (the final interface configuration screen), R-HE-7 (the tunnel switch); all
`planned` until built. `tools/sensediff` moves into `internal/ctl/migrate` (one implementation). The owner's CLI simplification plan
(NEXT-RELEASE section 13) decides later whether `migrate` keeps three subcommands.
