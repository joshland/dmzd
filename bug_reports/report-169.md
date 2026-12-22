# report-169: The migrator and migrate check read OPNsense's MVC filter rules in XML order, not by their sequence

**Status:** fixed in 2.5.17
**Found:** 2026-12-21, by the rule replay on a field unit's export (kept outside the repository): its first rule in the XML has the highest
sequence but one
**Issue:** -
**Area:** OPNsense migrator (`internal/migrate/opnsense/firewall.go` `filterRules`), `dmzctl migrate check` (`internal/ctl/migrate/check/rules.go`)
**Requirements:** R-FW-59
**Severity:** high: where the XML order differs from the sequence, rules land out of order and first-match decides differently

## What happens

OPNsense evaluates its MVC filter rules (OPNsense/Firewall/Filter/rules) by their `sequence` field. An export lists them in the order they were
stored, which after edits is not the sequence order. Both readers took the XML order.

## The fix

Both sort the MVC rules by `sequence` (ascending, equal ones in XML order); when a rule has no readable sequence the XML order is kept. The
legacy list (filter/rule) has no sequence and keeps its order.

## Proof

TestConvert_Report169_MVCRulesBySequence (fails before the fix), on the replay fixture, whose first rule in the XML has sequence 65; the replay
judges it.
