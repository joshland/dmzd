# report-175: "LAN to any" followed by other pass rules gave lan_to_wan: deny, so the LAN had no way to the internet

**Status:** fixed in 2.5.24 (TestConvert_RFW59_PassAnyFollowedByPassesIsThePreset)
**Found:** 2026-12-22, `dmzctl migrate check` on the field node that takes over an OPNsense secondary (the export is kept outside the repository)
**Issue:** -
**Area:** the migrator (`internal/migrate/opnsense/firewall.go`, `lastOn`); `migrate check` was right
**Requirements:** R-FW-59, R-MIG-4
**Severity:** critical for a cutover: after the takeover the LAN clients would reach the other zones but not the internet

## What happens

The export's LAN rules are "Default allow LAN to any" (third) and then several "Allow Egress Traffic" passes from aliases to any. The migrator
makes "LAN to any" the `lan_to_wan: allow` preset only when it is the last rule on the interface, since dmzd decides the migrated rules before
the preset and a later rule would then be decided first. Here the later rules exist, so it wrote `lan_to_wan: deny` and the rules in their place,
and the report said "no LAN rule that passes everything to any destination was found". `migrate check` read the same rules as a "LAN to any"
and reported seven DIFFERS rows ("lan_to_wan is not allow: the rule's way to the internet is missing").

## Fix

A later **pass** does not count: on *Sense it was dead after "LAN to any" (the first match wins), and decided first by dmzd it passes what the
preset passes. A later block or reject still keeps `deny` (TestConvert_RFW59_FilterRulesInPlace). The field export now converts with
`lan_to_wan: allow` and `migrate check` reports no differences.

For a node already converted: set `lan_to_wan: allow` in its file, or convert the export again with 2.5.24.

## Also

`migrate check` before the takeover listed 161 NOT LIVE rows (every DNS name, route and address) around the seven that mattered: the group now
lists the services and counts the rest in one line while `dmzd.service` is not running (R-MIG-17).
