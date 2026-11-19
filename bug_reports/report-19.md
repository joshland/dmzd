# report-19: the import page shows only a count of static routes, and the interface selection is not applied until "Convert again"

- **Status:** fixed in 1.40.39 (rig proof n/a)
- **Found:** 2026-11-18, owner, webbs importer on a real OPNsense export (`config-fw0...xml`, standalone, no VIPs); screenshots in `bug_screen/` (16-56-40 to 16-57-07)
- **Area:** webbs import page (`internal/webbs/assets/migrate.js`), migration overview (`internal/migrate/opnsense/overview.go`)
- **Requirements:** R-WEB-35 (the five steps), R-WEB-34 (--node addresses matched to interfaces), R-MIG-10 (static routes). A new R-WEB id is needed for the route and gateway detail.
- **Severity:** medium: the admin cannot tell from the page what the static routes are or what became of them; the page lets the admin reach Review with a file that does not validate.

## What happens

1. **Step 3 (Addresses and gateways):** "Also in the export: 4 static route(s), BGP is enabled. The review step says what became of them." Only a count (`ov.Routes`) is shown: no destination, next hop, gateway, interface or description per route. The BGP line is likewise a bare flag.
2. **Gateways table:** `HE_TUNNELV6` and `WAN_DHCP` have an empty Address column with no explanation (dynamic gateways). Nothing says which gateway each static route uses or which became the WAN default.
3. **Review step:** the review lists no per-route result. The route outcome (`routes.go`: mapped as `routes:`, or `Unmapped` with the reason that the next hop is not inside a LAN zone) is only in the collapsed Mapped (23) and Not migrated (14) lists, with no link from step 3.
4. **Interfaces to Review:** step 2 shows "match found: ens19 ... so it is selected" and a preselected ens18 for vtnet0, but the Review step still has `mac: FILL-IN-MAC-OF-vtnet0` and `...-vtnet1`, "3 errors" and `links[0].match.mac: expected MAC like aa:bb:cc:dd:ee:ff`. The selection only takes effect after pressing "Convert again", and nothing tells the admin so (the page moves on with "Next: addresses"). The Review step also lists "mac: no MAC for vtnet0 ... give `--mac`", which is a CLI hint on a page that has the selector.
5. Smaller: the `lan` review line says the domain is the system domain, and the WAN IPv6 line asks for tunnel fields and a secret file: both correct but give no way to fill them in on the page.

## Expected

- Step 3 lists every static route (destination, gateway name and address, interface, description, enabled or disabled) and, per route, its fate: written to `routes:` or not migrated with the reason (R-MIG-10), using the same report rows as Review. Dynamic gateways say "dynamic (DHCP / tunnel)". BGP shows its neighbours and what became of them (R-RTG-9).
- A selection in step 2 is applied to the converted file when the admin leaves the step (or the step says plainly that Convert again is needed and Next is disabled until it is done), so Review does not show FILL-IN MACs for devices the admin has matched.
- Review does not show a CLI-only hint (`--mac`) where the page has the selector.

## Reproduction

Import an OPNsense export with static routes and a DHCP WAN into webbs (`dmzd-webbs`), keep the preselected interfaces, go through to step 5.

## Where in the code

`overview.go:104` (`o.Routes` is a count; `OvGateway` has no route detail), `migrate.js:246-272` (step 3), `migrate.js:235` (Convert again) and `:354` (FILL-IN scan), `internal/migrate/opnsense/routes.go` (the fate of each route).

## Fix and test

Fixed in 1.40.39 (R-WEB-37, R-WEB-38): step 3 lists routes with fate, dynamic gateways, the tunnel and the BGP neighbors (read-only); the step-2 choices are applied on leaving the step; the page report has no `--mac` hint. Tests: TestOverview_RWEB37_RoutesWithTheirFate, TestOverview_RWEB37_BGPNeighbors, TestImportE2E_RWEB37_StepsListRoutesGatewaysTunnelAndBGP, TestImportE2E_RWEB38_ChoicesAreAppliedOnLeavingStep2. The plan was: an overview test with a fixture holding mapped, unmapped and disabled routes (per-route rows with fate); a browser-harness case that the Review of a sample with preselected interfaces has no `FILL-IN-MAC` and validates.

## Related decisions

Q-WEB-2 (webbs edits the whole converted file), Q-MIG-3.
