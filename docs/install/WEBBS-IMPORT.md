# Importing an OPNsense or pfSense config with dmzd-webbs

> `gateway.yml` below is the legacy one-file form, read for one more release; `dmzctl migrate split` splits it into `node.yml` and `dmzd.yml` ([TWO-FILES.md](TWO-FILES.md)).

What the import does, what the owner described, and the gap between them. The decision on closing the gap is [Q-WEB-2](../decision/Q-WEB-2.md): **option C**, webbs edits the whole converted file (owner, 2026-11-18); slice 1 is built (R-WEB-32), the rest is the plan below.

## The workflow today

1. **Start `dmzd-webbs`** on the new machine (on both, for a pair) and log in with the one-time code. For a pair, pair the two nodes first (`pair` at the console, or **Find peer** in the browser): the import then knows both machines' interfaces.
2. **Open the import page**: *Import an OPNsense config…*, top right of the form.
3. **Choose the `config.xml`** (OPNsense: System > Configuration > Backups > Download; pfSense: Diagnostics > Backup & Restore). It is read and converted **in your browser** (WebAssembly); it is not uploaded, and the server never sees it or the passwords in it (R-WEB-16).
4. **Read the result**: counts (mapped, to review, not migrated), the converted `gateway.yml`, and the migration report. A backup has no MAC addresses, so every device (`vtnet0`, `vtnet1`, `ha0`) is a placeholder.
5. **Say which interface is which**: for each device, choose the interface of this machine (and of its pair) that takes its place from the list of what the kernel shows (name, MAC, link, IPv4). *Suggest by order* is a starting point. **Convert again.** For a pair, node `a` gets this machine's MACs and node `b` the peer's, and there are two files (R-WEB-30).
6. **Download** `gateway.yml` (and `gateway-<peer>.yml`); these are one-file documents.
7. **Outside webbs**: put the file at `/etc/dmz/gateway.yml`, `dmzctl validate`, then `dmzctl host takeover` (or `dmzctl bootstrap` for a pair).

Step 6 has an alternative: **Review and edit in webbs** (R-WEB-32) opens the whole converted file in an editor in webbs, with the migration report, Check and Save, and the install then offers the takeover (R-WEB-33).

What did **not** happen before: the converted config did not go into the provisioning form. The import page and the form are two separate tools; the form cannot review or adjust what the import made, and the file goes out of webbs for the rest.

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

## The decision and what is built (2026-11-18)

Q-WEB-2 is decided: **option C**. The \*sense administrators are the audience of this platform, so the import is the front door. In order:

1. **Built:** the whole-file editor (R-WEB-32 slice 1) and the takeover offer after the install (R-WEB-33). import, review and edit, save, install and take over, all from webbs.
2. **Next:** structured editors per section, generated from the schema so that they cannot drift from the validator; the interface choices of R-WEB-30 inside the editor; the round trip to the network-plan form for a file that fits it.
3. **Later:** guidance where the \*sense setup differs from dmzd (what the report calls *to review*), so that the admin decides in the editor instead of in a report.

## The import page as steps (R-WEB-35)

The page is wide, with five steps in tabs across the top and Back/Next under each: **1 Export** (where to get the file, what stays in the browser), **2 Interfaces** (the brief of the export, with the static addresses, then this machine's interfaces (and the pair's) to choose from; one in the network of the old address is selected and said to be a match), **3 Addresses** (CARP and alias addresses and what each becomes, gateways), **4 DHCP and DNS** (pools, reservations, resolver), **5 Review** (the report by level, the file, and the hand-off to the editor). A step that still needs the admin is marked red, a done one green. The test `TestImport_RWEB30_DropdownsFillEveryDevice` drives the page in headless Chromium over every sample export, `TestImport_RWEB30_DropdownsWithAPeer` with a paired peer.

## Section editors in the review page (R-WEB-36)

`/edit` shows one block per top-level section of the converted file (scalars as inputs, lists as one box per line, lists of flat mappings as tables with remove and add-row, nested mappings as fieldsets). Each block also has the section as text for what the fields do not reach, and the whole file as text still wins when it is changed. Validator messages appear under the section their key path names. A diff of the edited file against the converted one is shown under the sections (R-WEB-44, a line diff). The round trip to the network-plan form is a later slice.

## Routes, gateways, the HE tunnel and BGP on step 3; choices applied on leaving step 2 (R-WEB-37, R-WEB-38)

Step 3 lists every static route with its fate and reason, the gateways (a dynamic one says so and what dmzd does with it), the HE tunnel with its endpoints and the broker account read from the export (tunnel id and login; the password is never read), and the BGP neighbors read-only. Step 2 shows the gif as the HE tunnel. The interface choices of step 2 are applied when the step is left, so the review has no `FILL-IN-MAC` for a chosen device. The update password never passes through webbs (Q-WEB-4): the CLI import `dmzctl migrate opnsense --in config.xml --import-secrets` writes it straight into `/etc/dmz/he/update.secret` (0600, never overwritten without `--force`, in no output); otherwise `dmzd-webbs install` names the exact `sudo dmzctl secret set /etc/dmz/he/update.secret` and does not arm the update timer until the file exists (R-WEB-37); `tunnel.routed` is not built, so the review asks the admin to verify each LAN /64 at tunnelbroker.net (R-MIG-12).

## The activity log and step recovery (R-WEB-41, R-WEB-42, R-WEB-43)

`dmzd-webbs` keeps a record of what the operator did in `~/.dmzd/` of the operating user (mode 0700; for root under sudo, of `SUDO_USER`; never `/root`). The certificate and key stay in `~/.config/dmz-webbs/`.

| File | What |
|---|---|
| `~/.dmzd/webbs.log` | append-only, one line per event: time, run id, event, `key=value` fields; rotated to `webbs.log.1` above 1 MiB. Paths, step names, counts, exit codes and 12-digit fingerprints only: never a password, code, key or file content. |
| `~/.dmzd/webbs.state` | the last completed step (`started`, `imported`, `converted`, `draft-saved`, `peer-saved`, `installed`, `takeover-run`) with its path and time. |

Read the log without root: `dmzd-webbs log -n 100`. After an interrupted run the next start prints one `last time:` line that says what to do: install the saved draft (`sudo dmzd-webbs install FILE`), take the machine over (`sudo dmzctl bootstrap`), or, after a started takeover, `sudo dmzctl host confirm` if the machine is reachable, else wait for the rollback. The confirmation itself happens outside webbs and is not recorded as a step. The export's file name is never seen by the server (the import stays in the browser, R-WEB-16), so the log holds only the number of files and the report counts.
