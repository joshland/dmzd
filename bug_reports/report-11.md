# report-11: dmzctl has no `dhcp` command (the import was dropped by the A-7 move of the Kea client)

- **Status:** fixed in 1.34.14 (rig proof pending: phase A `A.M.help`, `A.H4`..`A.H7` failed in run 235 on build 6876290 and must pass on the fix)
- **Found:** 2026-11-13, rig run 235 (phase A, hostc): `dmzctl dhcp -h` and `dhcp reserve` answered `invalid choice: 'dhcp'`.
- **Area:** cli
- **Requirements:** R-CLI-4
- **Severity:** high for a release (a whole command group missing); no data effect.

## What happens

Commit 66add42 (A-7) moved the Kea control-socket client to `internal/kea` and removed `_ ".../internal/ctl/dhcp"` from `cmd/dmzctl/groups.go`. The package registers
`dhcp` in its `init`, so without the import the command does not exist. `make check` did not notice: no unit test ran the real command list.

## Expected

`dmzctl dhcp status|leases|history|release|reserve` exist (docs/spec/cli.md).

## Reproduction

`go build ./cmd/dmzctl && dmzctl dhcp -h`. Rig: run 235, A.M.help, A.H4, A.H5, A.H6, A.H7.

## Where in the code

`cmd/dmzctl/groups.go`.

## Fix and test

The import is back. `TestGroups_RCLI4_EveryRegisteringPackageIsImported` (cmd/dmzctl) fails when any `internal/ctl/*` package that calls `cli.Register` is not imported by `groups.go`; it fails on the old file.
