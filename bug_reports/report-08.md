# report-08: `dmzctl confirm` is shadowed by a stub that sends a local user to `--host`

- **Status:** fixed in 1.34.1 (rig proof pending: block AP, which found it in run 215, runs again on the fix)
- **Found:** 2026-11-11, rig run 215, block AP (the daemon-path block), on hosta and hostc.
- **Area:** CLI, apply
- **Requirements:** R-APPLY-53 (`dmzctl confirm`), R-APPLY-49
- **Severity:** high. On a box with the daemon running, an apply that waits for a confirm could not be confirmed with `dmzctl confirm`; it rolled back at the end of the window.

## What happens

`internal/ctl/remotecmd` registers a stub command for each of `config`, `plan`, `confirm` and `rollback` (so that `--host` can parse them). `confirm` is also a core command
(`internal/cli/core.go`, R-APPLY-53). In the real `dmzctl` binary, which links `remotecmd`, both exist and the stub answers:
`dmzctl: confirm works through the API of a remote dmzd: use --host [user@]host (docs/REMOTE.md); on the box, run dmzctl apply`, exit 1.

## Expected

`dmzctl confirm` on the box confirms the pending apply through the daemon's socket (R-APPLY-53).

## Reproduction

`go build ./cmd/dmzctl && ./dmzctl confirm` printed the remote message instead of "the daemon is not running: there is nothing to confirm". Rig run 215: `A.AP.confirm` and `A.AP.rollback` FAIL on both nodes with that message.

## Where in the code

`internal/ctl/remotecmd/remotecmd.go`, `init`: the stub loop did not skip names the core already has. The unit test of the `confirm` command (`TestConfirm_RAPPLY53_ConfirmsThePendingApply`) lives in package `cli`, which does not link `remotecmd`, so it passed.

## Fix and test

`init` skips a stub whose name is a core command. `TestConfirmIsTheLocalCommand_RAPPLY53` (in `remotecmd`, so it links what the binary links) checks that exactly one `confirm` exists and that it is the local one; it failed before the fix.

## Not fixed here

`rollback` has only the stub: there is no local `dmzctl rollback`. If one is wanted it is a requirement of its own (the daemon has the endpoint).

## Related decisions

Q-APPLY-10.
