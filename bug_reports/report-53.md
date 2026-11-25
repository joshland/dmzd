# report-53: the migrator ignores the legacy filter rule list: pfSense rules are neither read nor reported

- **Status:** fixed in 1.40.92
- **Found:** 2026-11-24, agent, while writing `tools/sensediff` (the cutover difference report) against the synthetic fixtures and a real pfSense export
- **Area:** migration
- **Requirements:** R-MIG-4, R-MIG-6, R-MIG-11
- **Severity:** medium: a pfSense cutover silently loses every filter rule and the default "LAN to any" rule; nothing in the report says so

## What happens

The migrator reads filter rules only from the OPNsense MVC list, `OPNsense/Firewall/Filter/rules/rule` (`lanAllowAll` and `otherRules` in
`internal/migrate/opnsense/firewall.go`). pfSense (and older OPNsense) keep their rules in the legacy list, `filter/rule` (`<type>`,
`<source><network>`/`<address>`/`<any/>`, `<disabled/>`). That list is in the "known sections" set of `convert.go` (line ~795), so it is not even
reported as an unknown section. As a result:

1. The default "allow LAN to any" rule of a pfSense export is not seen: `firewall.lan_to_wan` is written as `deny` (synthetic fixture
   `testdata/pfsense.xml`: its only rule is that rule, the output says `lan_to_wan: deny`).
2. None of the other legacy rules is in the report: a real pfSense export with 91 rules gives a migration report with no "filter rules" line.

## Expected

R-MIG-6: the "LAN to any" pass rule gives `lan_to_wan: allow`; other rules are listed, never translated. R-MIG-11: the sections pfSense and
OPNsense share, `filter` among them, are converted by the same code. R-MIG-4: every item not mapped is in the report with its reason.

## Reproduction

    go run ./cmd/dmzctl migrate opnsense --in internal/migrate/opnsense/testdata/pfsense.xml --out /tmp/x
    grep lan_to_wan /tmp/x/gateway.yml      # lan_to_wan: deny
    grep -i filter /tmp/x/migration-report.md   # nothing

`dmzctl migrate check` (`internal/ctl/migrate/check`) reads both lists itself (`rules.go`, `TestRules_LegacyListIsRead`), so a cutover check shows the rules as BY HAND rows.

## Where in the code

`internal/migrate/opnsense/firewall.go`: `lanAllowAll`, `otherRules`; `convert.go`: the known-sections set.

## Fix and test

Fixed in 1.40.92: `filterRules` in `firewall.go` reads both lists in one shape, and `lanAllowAll` and `otherRules` use it, so the browser import
(wasm, the same converter) has the fix too. Tests: `TestConvert_RMIG6_Report53_LegacyFilterRules` (the pfSense fixture gives `lan_to_wan: allow`; an enabled legacy rule
is listed under "filter rules", a disabled one is not) and `TestRules_LegacyListIsRead` (the check then shows the legacy LAN rule as covered). The plan was: read `filter/rule` in both functions (enabled unless `<disabled>` is present and not `0`; action from `<type>`; source and
destination from `<network>`/`<address>`/`<any/>`, `<not/>`), with a test that the pfSense fixture gives `lan_to_wan: allow` and a test that a
legacy rule other than the LAN rule is listed under "filter rules". The browser import (wasm) shares the code and gets the same fix.

## Related decisions

Q-MIG-3 (pfSense in the migrator).
