# report-182: after a restart with another key, the split elector's slices come out differently from run to run (TestHost_RELECT21 fails in CI)

**Status:** open
**Found:** 2026-12-28, CI run 1978 (master 0aca76e4, 2.5.35); the same test failed in CI run 1960 (2.5.29). Both runs are in the run archive.
**Issue:** -
**Area:** the split-ha elector host (`internal/ha/elector/host`), the key-mismatch path
**Requirements:** R-ELECT-21
**Severity:** medium: split-ha pairs only, and only when one node runs with another key (a key rotation done on one side, a restored node). It may be
a test race, but the two failures disagree in a way that would matter on a pair: one leaves a VIP dark, the other puts it on the wrong node.

## What happens

`TestHost_RELECT21_AnotherKeyIsReportedAndIsNoSplitBrain/mismatch`, the lab's case: node a carries both slices, node b restarts with another key,
and after 2 s (more than the startup grace and a dead interval) b must hold nothing and a must still hold b's slice. Line 404 fails, with two
different outcomes:

- run 1960: `b holds false false, a holds b's VIP false`: nobody holds slice B, so its VIP is dark.
- run 1978: `b holds true true, a holds b's VIP false`: the restarted node with the wrong key holds both slices, and a has let go of B.

Locally the test passes (`go test -race -count=6`, 6 of 6, 2026-12-28). The CI runners are slower and run many packages at once.

## Expected

R-ELECT-21: a node whose adverts the peer cannot verify (another key) reports the mismatch and takes nothing back from a peer that holds the
slices; the peer keeps them. The outcome must not depend on timing.

## Reproduction

Not yet reproduced outside CI. Next step: run the test under load (`-race -count=50 -cpu 1,2` beside a CPU hog) and log each elector's view
of the peer at the 2 s mark.

## Where in the code

`internal/ha/elector/host/host_test.go:371` (the test, the restart at line 401); the elector's handling of an advert that fails verification
and of the startup grace in `internal/ha/elector`.

## Fix and test

Not yet. First decide whether the elector or the test's 2 s window is wrong: if a's view of b changes when b restarts with another key (a
drops slice B), that is the product's bug.

## Related decisions

Q-HA-52 (the elector), Q-HA-54 (key mismatch).
