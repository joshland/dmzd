# report-138: a restore point in a folder the user cannot read loops forever, so a non-root in-process apply hangs

**Status:** fixed in 2.1.94 (TestTake_RCLI55_UnreadableFolderFailsInsteadOfLooping)
**Found:** 2026-12-14, `make check` on a development host: `TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon` hung until the 10-minute test timeout
**Area:** restore points (`internal/restorepoint`)
**Requirements:** R-CLI-55
**Severity:** medium: `dmzctl apply` (in-process) run without root on a box whose `/var/lib/dmz/restore` exists hangs with a busy CPU and never applies; R-CLI-55 says a point that cannot be taken never fails the apply

## What happens

1. Before an in-process apply, `restorepoint.Safe` calls `Take`, which picks a free name for the point: it tries `<time>-<reason>`, then `-2`, `-3`, ... until `os.Lstat` says the name does not exist.
2. When the folder cannot be read (root's `/var/lib/dmz/restore`, mode 0700, and a user without root), `Lstat` returns *permission denied* for every name. That is not *does not exist*, so the loop tries the next number forever.
3. The CLI test above runs `dmzctl apply --tags dns` in-process with no `DMZ_ROOT`, so its restore point goes to the host's own `/var/lib/dmz/restore`. On a host where that folder exists and belongs to root, the test hangs.

## Expected

`Take` tries the next name only when the name exists; any other error fails the point, and `Safe` prints its one line and the apply goes on (R-CLI-55). A test never takes a point in the host's state folder.

## Reproduction

As a user without root, on a host with `/var/lib/dmz/restore` owned by root, mode 0700: `go test -run TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon ./internal/cli` hangs (before the fix).

## Where in the code

`internal/restorepoint/restorepoint.go`, `Take`: the name loop. `internal/cli/cli_test.go`, `TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon`: the in-process cases ran without a scratch root.

## Fix and test

- `Take` returns the `Lstat` error unless it is *does not exist* or the name exists. `TestTake_RCLI55_UnreadableFolderFailsInsteadOfLooping` makes the folder mode 0000 and needs `Take` to return an error within 5 s (skipped as root); it times out on the old code.
- The CLI test gives its in-process cases a temporary `DMZ_ROOT`, so the point is taken there.

## Related decisions

Q-CLI-15 (recovery as a lifecycle feature, R-CLI-55).
