# Golden changes

A log of every change to `reference/`. It keeps each golden change auditable: what changed, why, which test proves it, and who allowed it. The rules are in
CLAUDE.md, "Changing the goldens". Newest first. A change that also differs from the inherited goldens has a row in [DEVIATIONS.md](DEVIATIONS.md) as well.

| Date | Commit | Ids | Files | Review |
|---|---|---|---|---|
| 2026-11-10 | fcc59cb | S-6, Q-FW-11, R-FW-5, R-FW-6 | 18 × `etc__dmz__nftables.hold`; `reference/gateway.schema.json` (the `hold_ssh` default) | Backfilled 2026-11-10. hold_ssh defaults to lan; WAN-side ssh in hold metered per source; per-source ICMP/ICMPv6 limits; ND only at hop limit 255. The schema edit predates the rule that keeps `gateway.schema.json` the owner's: the owner should confirm it. To check: the producing test and the update path that wrote the files. |
| 2026-11-10 | 36c070c | S-1, report-04, R-SW-41 | 3 × `usr__lib__dmz__ha__wan.sh`, 3 × `usr__lib__dmz__ha__wan-check.sh` (the shared-WAN examples) | Backfilled 2026-11-10. wan.sh reads the lease env with typed parsing instead of sourcing it. To check: the producing test and the update path. |
| 2026-11-09 | 8dc50bf | Q-REPO-3 (option A) | 373 files across all 18 examples (the banner line) | Backfilled 2026-11-10. The rendered banner is the single word `dmzd`; one line per file. |
| 2026-11-11 | 165ff05 | R-HA-29, Q-HA-21 | 6 × `usr__lib__dmz__ha__notify.sh` (gateway-bird-ha, gateway-ha-6in4, gateway-ha-shared-wan, gateway-ha-shared-wan-lab, gateway-ha-shared-wan-secondary, gateway-ha-vpn) | Written by `make golden-update`. notify.sh reads the previous state, infers a cause and appends a JSON line to /run/dmz/ha.history (last 100 kept). Proved by TestHA_RHA29_RoleHistory, which runs the rendered script under sh. `sh -n` on all six. |
| 2026-11-12 | (this commit) | S-9, R-SEC-25 | 3 × `etc__systemd__system__dmz-ha-guard.service` (gateway-ha-shared-wan, -lab, -secondary) | Written by `make golden-update`. The guard unit gains ten confinement lines (`NoNewPrivileges`, `ProtectClock`, `ProtectKernelLogs`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectHostname`, `RestrictRealtime`, `MemoryDenyWriteExecute`, `RestrictAddressFamilies`, `SystemCallArchitectures`); test `TestSEC_RSEC25_UnitHardening`. |
