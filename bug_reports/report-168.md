# report-168: The migrator writes an interface group's rules in export order, after the member interfaces' own rules

**Status:** fixed in 2.5.17
**Found:** 2026-12-21, by the rule replay (TestNetns_RFW59_ExportReplay) on its synthetic export
**Issue:** -
**Area:** OPNsense migrator (`internal/migrate/opnsense/rules.go` `migrateRules`)
**Requirements:** R-FW-59, R-FW-53
**Severity:** high where an export has group rules: a group's block can come after a member's pass and never match

## What happens

pf evaluates floating rules, then the rules of each interface group, then the interface's own rules. The migrator wrote every rule in the
export's order, so a group rule placed after a member's rules in the export (the usual case: groups are a separate tab) came after them in
dmzd too. In the replay's export, "no rdp from inside" (a group rule) came after the LAN's allow-all: *Sense blocks RDP out, dmzd passed it.

## The fix

Group rules are written first, in their order, then the interface rules. The rule fates (what `migrate check` lines up) keep OPNsense's order.

## Proof

TestConvert_Report168_GroupRulesBeforeInterfaceRules (fails before the fix); the replay's probe "inside rule 8" on the LAN.
