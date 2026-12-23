# report-172: OPNsense Source NAT rules (Firewall > NAT > Source NAT) are dropped silently

**Status:** fixed in 2.5.21 (TestConvert_RMIG6_SourceNATListAndDuplicates)
**Found:** 2026-12-22, planning the takeover of a field OPNsense HA pair from both nodes' exports (scrubbed, kept outside the repository)
**Issue:** -
**Area:** the migrator (`internal/migrate/opnsense`, firewall.go `snatRules`), its report and `migrate check`
**Requirements:** R-MIG-6 (outbound NAT), R-NAT-7; the unmapped-section rule of R-MIG-24
**Severity:** critical for a cutover: a node built from such an export sends the networks behind it out on the wrong address, or not at all

## What happens

Newer OPNsense keeps outbound NAT in the MVC list `OPNsense/Firewall/Filter/snatrules/rule` (fields `interface`, `source_net`,
`source_port`, `destination_net`, `target`, `target_port`, `staticnatport`, `nonat`, `sequence`, `enabled`, ...). The migrator reads only the
legacy `nat/outbound/rule`. The primary's export has 12 rules in the MVC list and none in the legacy one (outbound mode `advanced`): the
converted file has no `snat` from them, and **no report row mentions them** (not mapped, not to review, not unmapped). The secondary's export
has 9 legacy rules (migrated) and 11 MVC rules (dropped silently).

## Expected

Every enabled MVC Source NAT rule is migrated as a legacy outbound rule is (in `sequence` order; `nonat` as a no-NAT exception; a source or
destination alias resolved as R-MIG-6 does; a `target_port` or `staticnatport` that dmzd cannot express is a review or unmapped row), and an
export that carries both lists says which it took (OPNsense uses the MVC list after the upgrade). A list the migrator does not read is never
silent: R-MIG-24's rule (a section in the export is mapped, reviewed, unmapped or off) covers it.

## Reproduction

Any OPNsense export with `OPNsense/Firewall/Filter/snatrules/rule` entries: `dmzctl migrate opnsense --in config.xml` writes no `snat` for
them and the report has no row. A test fixture: the legacy fixture's outbound rules written in the MVC form.

## Fix and test

Read both lists in `snatRules`; a test that names R-MIG-6 with an MVC fixture (one rule per field shape, one `nonat`, one disabled), a test
that an export with both lists reports which list it took, and `migrate check`'s rows from the same items.

## Related decisions

Q-MIG-1 (the migrator's scope), Q-RTG-9 (remote networks as SNAT sources, R-MIG-23).
