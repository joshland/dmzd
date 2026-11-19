# report-20: the HE tunnel is mapped with placeholders; the tunnel id and login are not read from the export, and the page cannot take the password

- **Status:** partly fixed in 1.40.39 (rig proof n/a); the password entry and `routed:` remain open
- **Found:** 2026-11-18, owner, webbs importer, same export as report-19 (a `gif0` interface `opt1` "HE", gateway `HE_TUNNELV6`, an HE update password configured)
- **Area:** migrator (`internal/migrate/opnsense/convert.go` `tunnel`), webbs import page
- **Requirements:** R-MIG-7 (gif to HE tunnel; marked "built, gap; no test"), R-MIG-2 (no secret copied), R-HE-6 (a DHCP WAN needs the broker told), R-SEC-41 (`update.secret` in `/etc/dmz/he/`), R-VAL-108/109. A new R-WEB id for the page part.
- **Severity:** medium: the tunnel is the one IPv6 path for this firewall, and the admin must find tunnel id, login and secret file by hand outside the page.

## What happens

- The converter does recognise the gif (Review says "wan ipv6: the WAN is DHCP, so the broker must learn its address...") and writes `wan.ipv6.tunnel` with `update.tunnel_id: FILL-IN-HE-TUNNEL-ID` and `username: FILL-IN-HE-USERNAME`, so the file fails validation until edited. `convert.go:493` says the credentials are not in the export's `gif`; they are kept elsewhere in the config (to verify against the owner's file: the dynamic DNS / HE tunnel broker account, where the login and the tunnel id are stored beside the password), and the converter reads no such section.
- Step 2 lists `opt1 gif0` as "not a zone", step 3 lists `HE_TUNNELV6` with no address. Neither says the tunnel is migrated to `wan.ipv6`, and neither shows its endpoints (server IPv4, client and server IPv6).
- There is no field on the page for the update password. The Review text says to put it in `/etc/dmz/he/update.secret` by hand.
- R-MIG-7 has no test: no fixture has a gif.

## Expected (owner, 2026-11-18)

Recognise the tunnel and migrate it as far as the export allows; strip the password, and have the admin enter it elsewhere.

1. Read the tunnel id and username from the export where they are stored (not the password) and write them into `update:`, so the file validates; the password is never copied or shown (R-MIG-2), also not by the browser step (R-WEB-16).
2. Show the tunnel in the import steps (interfaces: `gif0` is the HE tunnel, not "not a zone"; addresses: server and client endpoints, its gateway), with what is mapped and what is left to the admin.
3. Take the password outside the converted file: a password field on the page whose value is not placed in `gateway.yml` or the report, and is written only to `/etc/dmz/he/update.secret` (mode 0600, R-SEC-41) as part of the takeover (R-WEB-33), or else an explicit step in the takeover that tells the admin to do it. Which of the two is a decision (Q-WEB-n) for the owner: the password is a secret that would pass through the webbs server.
4. A fixture with a gif (synthetic, documentation addresses) and tests for R-MIG-7: mapped on a static WAN (no `update`), mapped on a DHCP WAN with the id and login read, unmapped when not on the WAN or lacking an address.

## Routed prefixes (owner, 2026-11-18)

A /48 tunnel allows /64 routing, and the /64 may already be on the LAN. What the code does today (checked 2026-11-18): the LAN /64 of the export (`2001:db8:e85f:100::1/64`) is written as `lan.ipv6.prefix` and `address` (`convert.go:367`, global /64 only; another length is "not migrated"), and dmzd routes LAN prefixes without NAT66 (R-V6-7), so it routes if the broker routes the prefix to the tunnel. The `tunnel.routed:` list is *not built* (spec ipv6.md, validation.md:815), so it cannot be declared. The export holds no record of the routed prefixes (only the broker does).
Expected: Review states which LAN /64 depends on a routed prefix at the broker, flags a LAN /64 outside the tunnel's /48 or /64 neighbourhood that cannot be told apart (say "verify at tunnelbroker.net"), never writes a `routed:` key, and maps router advertisements from the export where the mapping is exact (R-MIG-4), else lists them as not migrated (`ipv6.ra` stays off with the reason, not silently). Whether `routed:` should be built is a decision, not part of this fix.

## Reproduction

Import an OPNsense export that has a HE gif tunnel and a DHCP WAN; read steps 2, 3 and Review.

## Where in the code

`internal/migrate/opnsense/convert.go:492-518`, `overview.go` (no tunnel in the overview), `internal/webbs/assets/migrate.js` (steps 2 and 3).

## Fix and test

Fixed in 1.40.39 for points 1, 2 and 4 and the routed-prefix part (R-MIG-7, R-MIG-12, R-WEB-37): the tunnel id and login are read from the dynamic DNS accounts (OPNsense plugin list, service he-net-tunnel, tunnel id in hostnames; legacy list dyndnses, type he-net-tunnelbroker, id in host; confirmed on the owner's export), written to `update:`, never the password; the tunnel is shown in steps 2 and 3; the Review has a verify-at-tunnelbroker.net line per LAN /64 and a second one outside the tunnel's /48; router advertisements map only for ramode unmanaged (ra true) and disabled or absent (ra false), other modes are listed as not migrated. Tests: TestConvert_RMIG7_* (fixture testdata/he-tunnel.xml), TestConvert_RMIG2_TunnelPasswordIsInNoOutput, TestConvert_RMIG12_*. **Remains open:** point 3, the password entry (owner decision pending; Review points at /etc/dmz/he/update.secret), and the `tunnel.routed:` key (not built, never written). The location of the id and login in the owner's export has to be read from the file itself (it is not in `samples/`); a redacted copy of that section (no password) would settle it.

## Related decisions

Q-MIG-3, Q-WEB-2; report-19 (same page).
