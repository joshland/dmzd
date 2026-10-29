# Reaching the rig CI (ci-audit and ci-dispatch)

The rig (hosta, hostb, hostc, cli1, cli2, cliw) is reachable only through Forgejo Actions on
`https://git.ashbyte.com`, repo `Firewallers/linux-dmzctl`. There is no SSH access; do not try.
The tooling lives in the sibling repo `../dmz-formula` (stdlib-only Python). Run every command
below from `../dmz-formula`, or (since 2026-10-28) from this repository: `tests/rig/` is a copy of the formula's rig tooling and
`credentials/` holds the owner's tokens (git-ignored). The copy is the working one for dmzd; the workflows the runners execute still live in the
formula repository (copies in `.forgejo/rig-workflows/`, inactive), so a change to the suites reaches the rig only after the same change is pushed there.

## Two accounts

| Role | Account | Credentials file / profile | Can do |
|---|---|---|---|
| ci-audit | `dmz-ci-audit` | `credentials/forgejo.ini` `[ci-auditor]` | read runs, job logs, artifacts (read-only) |
| ci-dispatch | `firewall-ci-dispatch` | `credentials/dispatcher.ini` `[ci-dispatch]` | start workflows (Actions write) |

Both tokens expire 2027-01-08. The files are mode 0600 and git-ignored. Never print, copy or
commit a token or password, and do not copy the credentials into this repo; point the scripts at
the files where they already are. Format: `../dmz-formula/docs/credentials-format.md`;
account notes: `../dmz-formula/docs/ci-auditor.md`, `../dmz-formula/docs/ci-dispatch.md`.

## Check access

    python3 tests/rig/ci_logs.py whoami          # audit token: shows the account

## Read (ci-audit)

    python3 tests/rig/ci_logs.py list --limit 15 [--workflow rig-suite] [--status failure]
    python3 tests/rig/ci_logs.py fetch RUN --out DIR      # INDEX.md, jobs/<job>.log, artifacts
    python3 tests/rig/ci_run.py state RUN                 # job states

Count checks in a job log with `grep " TEST .* PASS"`; line format is
`TEST <phase>.<id> PASS|FAIL|ERROR|SKIP [node] text`. A suite job exits non-zero when any check
fails, so all-success means zero failed checks. Use `--out` under a scratch directory, not in a repo.

## Start a run (ci-dispatch)

    python3 -u tests/rig/ci_run.py dispatch rig-inventory.yml          # read-only collection, ~3 min
    python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: V; he: off"
    python3 -u tests/rig/ci_run.py wait RUN --jobs N --timeout 540     # N = job count dispatch prints

- `--suite` replaces `tests/rig/SUITE` for that run only (lines separated by `;`; characters
  limited to letters, digits, space and `: ; , . _ = -`). It does not need a commit or push.
- `--dry-run` sends nothing. Use it first.
- Refused (exit 3) while any job is queued or running; do not use `--force` (it queues behind
  and a queued stop job can kill the next run's coordinator).
- `rig-stage1`, `rig-reboot`, `rig-provision`, `rig-network` change or reboot nodes and need
  `--confirmed`, which needs the user's explicit go for each run.
- Any suite run applies configuration to the nodes: ask the user first.
- Exit codes: 0 done, 1 a job failed, 2 timeout/unknown run, 3 refused, 4 usage/credentials.
- Keep each foreground wait under 10 minutes (`--timeout 540`, repeat); no sleep chains.
- Suite durations: A 71-84 min, B ~11-18, C ~30, V ~25, D ~4, E ~12; full list ~2 h 30.

## Notes

- Pushes to the formula repo that touch only non-trigger paths start nothing; marker files
  (`tests/rig/SUITE`, `STAGE1`, `REBOOT`, ...) start runs. Prefer dispatch over pushing.
- Node-side logs are in Loki as `{rig="dmz", host=...}`; see `../dmz-formula/credentials/` for the
  Grafana access file and ask before using it.
- A run whose later jobs never start can hold the `rig` concurrency group; cancelling needs the
  dispatcher token and is the user's call.
- To keep it cheap, hand dispatch/wait/fetch to a low-effort Haiku subagent with exact commands.

## Running from this repository (2026-10-28)

The rig workflows are in `.forgejo/workflows/rig-*.yml` here, dispatch-only (no push triggers: nothing starts without a dispatch), and `rig-suite`
runs `impl=dmzd` built from the dispatched commit (`dmzd_ref` empty). The tools read and dispatch in the repository named by the credentials
profile; point them at this one with

    export DMZ_CI_REPO=Firewallers/dmzd

Needed before the first dispatch (owner): `dmz-ci-audit` read access and `firewall-ci-dispatch` Actions write on `Firewallers/dmzd` (both tokens
get HTTP 403 there today), the org secret `DMZD_CLONE_TOKEN` (and variables `DMZD_REPO`, `DMZD_GO_VERSION`) visible to this repository, and the
runners enabled for it. The concurrency group `rig` is per repository, and `ci_run.py` checks busy runs only in the repository it dispatches to, so a
run here and a run in the formula repository can collide on the nodes: the owner serialises them.
