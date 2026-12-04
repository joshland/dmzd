# report-97: a data race between the guard's reload (SIGHUP) and its tick on the WAN device name

- **Status:** fixed in 2.1.2 (the unit test below runs under `-race` in `make check`)
- **Found:** 2026-12-03, CI run 1217 (2.1.1, `check` red: `TestRun_RCLI36_SignalsReadyAndRebind`, "timeout: the listener is retried"); reproduced locally with `go test -race -count=8 ./internal/haguardd`
- **Area:** HA guard (`internal/ha`, `internal/haguardd`)
- **Requirements:** R-SW-22 (the reload applies without a change of state), R-CLI-36
- **Severity:** low to medium: a data race, not a seen field failure; the worst outcome is a tick reading a half-written name and looking at the wrong interface for one round

## What happens

`Guard.Reload` writes `g.cfg` (so `WANName`) under `g.mu`; `wanPresent`, called from `observe` and the status paths outside that lock, reads `g.cfg.WANName`. The race detector reports it whenever a SIGHUP lands during a tick. Older CI runs were green because the window is short.

## Expected

No data race: the name `wanPresent` reads is published safely.

## Fix and test

`wanName` is an `atomic.Value` set in `NewGuard` and in `Reload`; `wanPresent` reads it. `TestRun_RCLI36_SignalsReadyAndRebind` under `-race` (10 runs clean) is the test; `make check` runs it with `-race`.
