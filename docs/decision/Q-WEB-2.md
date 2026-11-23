---
id: Q-WEB-2
title: "Hand an imported OPNsense config to the webbs provisioning form for review"
status: decided
raised: 2026-11-18
decided: 2026-11-18
decider: owner
blocks: [R-WEB-16, R-WEB-30]
spec: [docs/spec/webbs.md, docs/install/WEBBS-IMPORT.md]
related: [Q-MIG-3, Q-WEB-1]
superseded_by:
---

# Q-WEB-2: Hand an imported OPNsense config to the webbs provisioning form for review

## Question

After an OPNsense import, should the admin land back on the webbs provisioning form, filled in from the backup, for final adjustments and review, and how is the part of the backup that the form cannot show kept?

Owner, 2026-11-18, verbatim: "please also describe the workflow for importing the config. I imagined that we would go to an import screen, and that would return us to the webbs provisioning page for final adjustments / review."

## Context

Today the import page converts in the browser, lets the admin choose the new machine's interfaces for the MAC placeholders (R-WEB-30), and offers a download; the form is not involved. The workflow as it is, and the gap, are in [WEBBS-IMPORT.md](../install/WEBBS-IMPORT.md). The form is a network plan (topology, names, NICs, addresses, DHCP, HA, zones, IPv6); the converted file also holds firewall rules, NAT, reservations, routes, BGP and VPN, which the form does not know.

## Options

- **A. Hand-off with a carried remainder (recommended).** The import hands the form the plan fields (node a for this machine, node b for the peer) and the rest as carried data; the form opens filled in with the migration report beside it, and a save writes the edited plan merged with the carried remainder. Cost: a field-by-field mapping both ways and a merge rule where the two overlap; the form stays a network-plan editor.
- **B. Keep them apart.** Import converts and downloads; the form is for a new setup only. The workflow is documented (WEBBS-IMPORT.md) and the file is finished by hand. Cost: the admin's expectation above is not met, and review happens outside webbs.
- **C. The form edits the whole converted file.** Every section gets a form. Cost: very large, and it duplicates the spec's schema in a UI.

## Decision

Owner (2026-11-18), verbatim: "ideally, webbs will hndle the placement of the gateway.yml on the device, and then the install will allow me to install it for initial takeover.  Idealling pfsense/OpnSense import will be option c (q-web-2)  We are aggressively targetting admins of the *sense for this platform.  It is faster, cleaner, better, and has several core features which will make it more attractive.  It also requires less tuning in proxmx and other hypervisors."

What it means, in plain words:
- **Option C.** The pfSense/OpnSense import ends in webbs, and webbs edits the **whole** converted configuration, not only the network plan: every section of `gateway.yml` can be reviewed and changed there, then saved. The converted file is the starting document; the report of what was mapped, to review and not migrated sits beside it.
- **Placement and takeover.** webbs places `gateway.yml` on the device (it already installs it to `/etc/dmz/gateway.yml` with sudo, keeping the old file), and the install step then offers the **initial takeover** of the machine, so one tool takes an admin from the backup to a running firewall.
- **Who it is for.** Administrators of the \*sense firewalls are the audience of this platform (the owner: "aggressively targetting"): the import is the front door, and its quality is a product feature, not a convenience.
- Option A (the plan fields into the existing form, the rest carried) is not the destination; a staged path to C may pass through it.

## Actions

- [ ] spec webbs.md: R-WEB-32 (the whole-file editor, staged), R-WEB-33 (the takeover offer after the install); WEBBS-IMPORT.md.
- [ ] R-WEB-33: after the placement, validate, then offer `dmzctl host takeover` (standalone) or `dmzctl bootstrap` (a pair), with the rollback timer explained.
- [ ] R-WEB-32 slice 1: the converted file opens in a review-and-edit page in webbs with live validation and a save that places both nodes' files; later slices: structured editors per section from the schema.
