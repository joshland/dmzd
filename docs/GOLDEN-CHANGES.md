# Golden changes

A log of every change to `reference/`. It keeps each golden change auditable: what changed, why, which test proves it, and who allowed it. The rules are in
CLAUDE.md, "Changing the goldens". Newest first. A change that also differs from the inherited goldens has a row in [DEVIATIONS.md](DEVIATIONS.md) as well.

| Date | Commit | Ids | Files | Review |
|---|---|---|---|---|
| 2026-11-11 | 8a4702e | Q-CFG-8, R-VAL-20, R-VAL-213, R-VAL-274 | `reference/golden_errors`: 3 × `*-int` (.yml and .errors) removed, 3 × `*-float` cases added (.errors produced by the validator); `reference/gateway.schema.json` (integer allowed for `hostname`, reservation `hostname`, peer `name`) | Owner extended the rule to all of `reference/` for decision-driven changes (2026-11-11). Tests: TestHostLabel_QCFG8_IntegerIsAHostname, TestSchemaHostLabel_QCFG8. `make check` passes. |
| 2026-11-10 | fcc59cb | S-6, Q-FW-11, R-FW-5, R-FW-6 | 18 × `etc__dmz__nftables.hold`; `reference/gateway.schema.json` (the `hold_ssh` default) | Backfilled 2026-11-10. hold_ssh defaults to lan; WAN-side ssh in hold metered per source; per-source ICMP/ICMPv6 limits; ND only at hop limit 255. The schema edit predates the rule that keeps `gateway.schema.json` the owner's: the owner should confirm it. To check: the producing test and the update path that wrote the files. |
| 2026-11-10 | 36c070c | S-1, report-04, R-SW-41 | 3 × `usr__lib__dmz__ha__wan.sh`, 3 × `usr__lib__dmz__ha__wan-check.sh` (the shared-WAN examples) | Backfilled 2026-11-10. wan.sh reads the lease env with typed parsing instead of sourcing it. To check: the producing test and the update path. |
| 2026-11-09 | 8dc50bf | Q-REPO-3 (option A) | 373 files across all 18 examples (the banner line) | Backfilled 2026-11-10. The rendered banner is the single word `dmzd`; one line per file. |
