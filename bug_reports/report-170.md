# report-170: A zone's "pass any to any" becomes lan_to_wan: allow, which loses its way to the other zones

**Status:** fixed in 2.5.17
**Found:** 2026-12-21, by the rule replay on a field unit's export (kept outside the repository): a container network's allow-all
**Issue:** -
**Area:** OPNsense migrator (`internal/migrate/opnsense/rules.go`), `dmzctl migrate check` (`internal/ctl/migrate/check/rules.go`)
**Requirements:** R-FW-59, R-MIG-4
**Severity:** high: after the migration a zone that reached the other zones on *Sense reaches only the internet

## What happens

When a zone's last rule passes everything to any destination, the migrator writes `lan_to_wan: allow` and no rule (fate "preset"). The preset
is the way to the internet; *Sense's rule also passed the zone's traffic to every other zone and the networks routed behind them, which dmzd
then dropped.

## The fix

The preset stays, and the rule is also written in its place as a pass to the other zones' networks and the migrated routes (`to:` those
networks); the box itself is not among them, as before (Q-MIG-6). Its id is made after every other rule's, so the ids an earlier migration
wrote are unchanged. `migrate check` shows the row as `lan_to_wan: allow; rule <id>` and as DIFFERS when `lan_to_wan` is not allow.

A box migrated before this fix lacks the rule: `dmzctl migrate check` against the export now shows it as MISSING.

## Proof

TestConvert_Report170_PassAnyReachesTheOtherZones (fails before the fix); TestRules_OneRowPerRuleAndTheDefaultLANRule; the replay on the
export (12 probes from the zone to the others now agree).
