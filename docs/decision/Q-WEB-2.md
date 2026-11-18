---
id: Q-WEB-2
title: "Hand an imported OPNsense config to the webbs provisioning form for review"
status: open
raised: 2026-11-18
decided:
decider: owner
blocks: [R-WEB-16, R-WEB-30]
spec: [docs/spec/webbs.md, docs/WEBBS-IMPORT.md]
related: [Q-MIG-3, Q-WEB-1]
superseded_by:
---

# Q-WEB-2: Hand an imported OPNsense config to the webbs provisioning form for review

## Question

After an OPNsense import, should the admin land back on the webbs provisioning form, filled in from the backup, for final adjustments and review, and how is the part of the backup that the form cannot show kept?

Owner, 2026-11-18, verbatim: "please also describe the workflow for importing the config. I imagined that we would go to an import screen, and that would return us to the webbs provisioning page for final adjustments / review."

## Context

Today the import page converts in the browser, lets the admin choose the new machine's interfaces for the MAC placeholders (R-WEB-30), and offers a download; the form is not involved. The workflow as it is, and the gap, are in [WEBBS-IMPORT.md](../WEBBS-IMPORT.md). The form is a network plan (topology, names, NICs, addresses, DHCP, HA, zones, IPv6); the converted file also holds firewall rules, NAT, reservations, routes, BGP and VPN, which the form does not know.

## Options

- **A. Hand-off with a carried remainder (recommended).** The import hands the form the plan fields (node a for this machine, node b for the peer) and the rest as carried data; the form opens filled in with the migration report beside it, and a save writes the edited plan merged with the carried remainder. Cost: a field-by-field mapping both ways and a merge rule where the two overlap; the form stays a network-plan editor.
- **B. Keep them apart.** Import converts and downloads; the form is for a new setup only. The workflow is documented (WEBBS-IMPORT.md) and the file is finished by hand. Cost: the admin's expectation above is not met, and review happens outside webbs.
- **C. The form edits the whole converted file.** Every section gets a form. Cost: very large, and it duplicates the spec's schema in a UI.

## Answer

(open)
