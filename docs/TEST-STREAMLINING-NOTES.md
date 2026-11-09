# Notes on streamlining the tests

Running notes, kept while working (started 2026-11-08). Each item: what was seen, the cost, a proposal. Nothing here is decided; move an item to a decision record or a PLAN task when it is taken up.

## Unit tests and CI

1. **Tests that touch real paths only fail as root (CI runs 163, 165).** `paths.Root()` reads the process environment; tests that pass `DMZ_ROOT` through a `Ctx.Env` closure do not set it, so `RecordSync` and other writers fall back to `/var/lib/dmz/...`. Locally (non-root) the write fails silently and the test passes; in CI (root, parallel packages) another package's file leaks in. *Proposal:* a guard in `internal/paths` (or a shared `testutil.TestMain`) that fails the test binary when a path outside a temp dir or `DMZ_ROOT` is resolved while `go test` runs, plus one CI job that runs `go test` as root in a container so the gap shows up before a push. Fixed for the ha tests only (9912596); the other packages are not audited.
2. **`make check` is the only gate and it takes minutes; CI repeats it.** The push budget makes a red CI expensive (each fix is a push). *Proposal:* a `make precheck` that runs `go test -race` as root in a throw-away container (podman) so what CI sees is reproduced locally before the push.
