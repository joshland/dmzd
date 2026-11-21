---
id: Q-MIG-4
title: "What the migrated NICs are called on Linux: the *Sense device name (vtnet1) or the role (lan0)"
status: decided
raised: 2026-11-20
decided: 2026-11-20
decider: owner
blocks: []
spec: [docs/spec/migrate.md R-MIG-5, docs/spec/network.md]
related: [Q-WEB-6]
superseded_by:
---

# Q-MIG-4: What the migrated NICs are called on Linux: the *Sense device name (vtnet1) or the role (lan0)

## Question

Owner field test, 2026-11-20, dmzd-0: "Interesting - instead of wan and lan, we ended up with wan and vtnet1". After the import the box's takeover installs `10-dmz-wan.link` (the NIC becomes `wan0`) but `10-dmz-link-vtnet1.link` (the second NIC becomes `vtnet1`, a FreeBSD driver name), next to `10-dmz-lan.network` and a `vlan01` VLAN for the `kubernetes` zone.

## Context

`internal/migrate/opnsense/convert.go` `linkFor`: an interface with no VLAN children is declared inline (`match: {mac}, name: wan0`), so its NIC gets the zone's name. An interface that is the **parent of VLANs** (here the LAN with the `kubernetes` VLAN) goes through `declare(dev)`: an ethernet link named by `linkName(dev)`, the *Sense device (`vtnet1`), and the zone refers to it (`link: vtnet1, name: lan0`). The rule is by construction, not stated in R-MIG-5; the same admin gets `wan0` and `vtnet1` side by side, and `ip link` shows a name that exists on no Linux box by default. The VLAN link is also named after its *Sense device (`vlan01`), where pfSense names it `vtnet0.11` (`vtnet0v11`).

## Options

- **A. Keep the device names** (today). Traceable to the old config, one-to-one with the export; the Linux box has a FreeBSD name.
- **B. Role names for NICs the zones sit on**: the parent NIC of a LAN with VLANs is named by its zone interface (`lan0`), a VLAN link by `<parent>v<id>` (`lan0v11`) unless it has a description-based zone name; the device name stays in the migration report ("vtnet1 is now lan0"). A NIC that is only a VLAN parent with no untagged zone keeps `<role>-trunk` style naming to be chosen. Cost: a golden and the importer's tests change; a name no longer matches the export.
- **C. B as the default and the admin can rename each NIC in step 2 of the import** (R-WEB-30 already lists the NICs): the field is a name, validated as a Linux interface name.

## Recommendation

C (B as the default), so the box reads wan0/lan0 and an admin who wants vtnet1 can say so.

## Decision

Owner (2026-11-20), verbatim: "q-mig-4: option c"

Option C: the importer names the NICs by role by default (the LAN's parent NIC `lan0`, a VLAN link `<parent>v<id>`), the *Sense device name stays in the migration report, and step 2 of the webbs import has a name field per NIC (validated as a Linux interface name) so an admin who wants `vtnet1` can say so.

## Actions

- [ ] (in progress, 1.40.60) Spec change in R-MIG-5 and the importer, test first (named test), migration report line, webbs step 2 field if C.
