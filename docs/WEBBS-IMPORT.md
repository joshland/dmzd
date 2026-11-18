# Importing an OPNsense or pfSense config with dmzd-webbs

What the import does today (1.40.33), what the owner described, and the gap between them. The decision on closing the gap is [Q-WEB-2](decision/Q-WEB-2.md).

## The workflow today

1. **Start `dmzd-webbs`** on the new machine (on both, for a pair) and log in with the one-time code. For a pair, pair the two nodes first (`pair` at the console, or **Find peer** in the browser): the import then knows both machines' interfaces.
2. **Open the import page**: *Import an OPNsense config…*, top right of the form.
3. **Choose the `config.xml`** (OPNsense: System > Configuration > Backups > Download; pfSense: Diagnostics > Backup & Restore). It is read and converted **in your browser** (WebAssembly); it is not uploaded, and the server never sees it or the passwords in it (R-WEB-16).
4. **Read the result**: counts (mapped, to review, not migrated), the converted `gateway.yml`, and the migration report. A backup has no MAC addresses, so every device (`vtnet0`, `vtnet1`, `ha0`) is a placeholder.
5. **Say which interface is which**: for each device, choose the interface of this machine (and of its pair) that takes its place from the list of what the kernel shows (name, MAC, link, IPv4). *Suggest by order* is a starting point. **Convert again.** For a pair, node `a` gets this machine's MACs and node `b` the peer's, and there are two files (R-WEB-30).
6. **Download** `gateway.yml` (and `gateway-<peer>.yml`).
7. **Outside webbs**: put the file at `/etc/dmz/gateway.yml`, `dmzctl validate`, then `dmzctl host takeover` (or `dmzctl bootstrap` for a pair).

What does **not** happen: the converted config does not go into the provisioning form. The import page and the form are two separate tools; the form cannot review or adjust what the import made, and the file goes out of webbs for the rest.

## The workflow the owner described (2026-11-18)

> "I imagined that we would go to an import screen, and that would return us to the webbs provisioning page for final adjustments / review."

Import screen, then back to the **provisioning page**, filled in from the backup, for final adjustments and a review, then save (both nodes of a pair) and install, all inside webbs.

## The gap

The provisioning form is a **network plan**: topology (standalone, static-VIP pair, shared-WAN pair), host name, WAN/LAN/zone names and NICs, addresses, DHCP range, DNS, the HA link, the VIPs, IPv6, bonds and VLANs. The converted file is a **whole configuration**: all of that, and firewall rules, NAT and port forwards, DHCP reservations and relays, DNS overrides, routes, BGP, VPN. The form can show and edit the first part; it knows nothing of the second.

So a hand-off has two halves:

| Half | What | In the form? |
|---|---|---|
| Network plan | the fields above, from the converted file (and the CARP virtual IPs for the HA shape) | yes: filled in, editable |
| Carried | everything else the converter produced | no: kept as it is, shown for review, written out with the plan |

## What would be built (proposal, not built)

- The import page gets **Use this in the provisioning form**. It hands the form the plan fields of the converted file (node `a` for this machine, node `b` for the peer when paired) and the carried remainder; the browser still sends nothing but that, on the admin's action.
- The form opens filled in, with the **migration report beside it** (what was mapped, what needs a decision, what was not migrated) and the MAC choices already made.
- **Save** writes the plan edits merged with the carried remainder: one file for this node, two for a pair, with the same checks as today (`validate`, the pair cross-checks).
- The download on the import page stays, for an admin who wants the converted file as it is.
- A paired node starts on **HA · static VIP**, with Standalone greyed out (R-WEB-31); a CARP export maps to exactly that shape.

Open points for the decision: where the carried part is held between pages, what the form may change that the carried part also names (for example a LAN address used in a firewall rule), and whether a field the form cannot show may still be edited.
