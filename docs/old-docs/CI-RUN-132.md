# CI run 132 (ci.yml, push of 1e58990, 2026-11-06)

What it was: the normal CI workflow that runs on every push to this repository, started by the push of dmzd 1.24.0. It is not a rig run. It runs six jobs in
parallel. The rig tooling reported "the rig is busy: run 132 provider (running)" while it ran, because `provider` is one of its jobs and the busy check counts
any running workflow in the repository. It finished at 21:28Z, so the rig was never busy.

| Job | What it does | Result |
|---|---|---|
| check | `make check`: gofmt, vet, staticcheck, all Go tests with `-race` | success |
| provider | builds and tests the Terraform provider | success |
| freshness | checks generated files are current | success |
| vuln | Go vulnerability scan | success |
| python | the Python tests of the rig tooling (`tests/`, 191 passed, 7 skipped) | **failure: 1 test** |
| summary | fails when any job failed | failure (only because of python) |

## The one failure

`tests/test_rig_xrig.py::QHA6::test_the_pair_is_v2_and_hostc_is_not`

The test said the rig's cross-rig configs for hosta and hostb are schema v2 and hostc's is not (`assertNotIn("schema_version", ...)`). That was true when it was
written. On 2026-11-05 the owner made schema v2 the standard (Q-CFG-5) and I moved the examples to v2. hostc's rig config is built from an example, so it now
has `schema_version: 2` and the test's old expectation failed.

It is a stale test, not a defect in dmzd: no rendered output, no daemon and no rig behaviour is involved. Our own Go checks (`make check`) passed.

Fix: the test is now `test_every_node_is_v2` and asserts v2 for hosta, hostb and hostc (Q-CFG-5). Committed with this note.

## Lesson

I ran `make check` before the push, which covers only the Go side. The Python tests run only in CI. Before a push, run `python3 -m pytest -q tests` as well (about two minutes).
