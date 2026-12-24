# Reaching the rig CI (ci-audit and ci-dispatch)

The rig (hosta, hostb, hostc, cli1, cli2, cliw, rig-sa's sa-a, sa-b, sa-cli, sa-isp, and the single-node lane's clic) is reachable only through Forgejo Actions on
`https://git.ashbyte.com`, repo `Firewallers/dmzd` (set `DMZ_CI_REPO=Firewallers/dmzd`). There is no SSH access; do not try.
The tooling is in this repository (`tests/rig/`, stdlib-only Python) and the workflows the runners execute are `.forgejo/workflows/`. Run every
command below from the repository root. `credentials/` holds the owner's tokens (git-ignored, INI files, mode 0600).

## Two accounts

| Role | Account | Credentials file / profile | Can do |
|---|---|---|---|
| ci-audit | `dmz-ci-audit` | `credentials/forgejo.ini` `[ci-auditor]` | read runs, job logs, artifacts (read-only) |
| ci-dispatch | `firewall-ci-dispatch` | `credentials/dispatcher.ini` `[ci-dispatch]` | start workflows (Actions write) |

Both tokens expire 2027-01-08. The files are mode 0600 and git-ignored. Never print, copy or
commit a token or password, and do not copy the credentials into this repo; point the scripts at
the files where they already are.

## Check access

    python3 tests/rig/ci_logs.py whoami          # audit token: shows the account

## Read (ci-audit)

    python3 tests/rig/ci_logs.py list --limit 15 [--workflow rig-suite] [--status failure]
    python3 tests/rig/ci_logs.py fetch RUN --out DIR      # INDEX.md, jobs/<job>.log, artifacts
    python3 tests/rig/ci_run.py state RUN                 # job states

Count checks in a job log with `grep " TEST .* PASS"`; line format is
`TEST <phase>.<id> PASS|FAIL|ERROR|SKIP [node] text`. A suite job exits non-zero when any check
fails, so all-success means zero failed checks. Use `--out` under a scratch directory, not in a repo.

### Run logs last 14 days (2026-12-24)

Forgejo now runs its ARCHIVE jobs: a run's job logs and artifacts are deleted 14 days after it ran (owner, 2026-12-24). The durable copy is the private run archive `../run_history/dmzd-runs/`, outside this repository, written by `tests/rig/ci_logs.py fetch N --out ../run_history/dmzd-runs` (`--artifacts` for a release or a cited rig artifact): `run-<N>/INDEX.md` (summary, job table, failing lines), `run-<N>/run.json`, `run-<N>/jobs/<job>.log`, and one `INDEX.md` line per run. The background loop that waits for a run fetches it when it ends:

    python3 tests/rig/ci_run.py wait N --timeout 3600; python3 tests/rig/ci_logs.py fetch N --out ../run_history/dmzd-runs

A run cited in the spec, a decision, a bug report or a summary is in the archive before the citation is committed. Runs 1822 to 1966 were back-filled on 2026-12-24. Runs below 1822 are in the older archive below. Rig detail beyond the job logs is in Loki, whose own retention applies.

### Pruned runs (2026-12-18)

Forgejo keeps runs from 1822 on. Runs 1 to 1821 were pruned with `tools/forgejo-purge-runs.py` (the last pass on 2026-12-18, `--before 1822`). A run number
cited in the spec, a decision or a bug report below 1822 is read from the owner's archive, outside this repository (`../run_history/dmzd-archive`):
`run-index.tsv` maps each run number to its jobs and log files (`actions_log/Firewallers/dmzd/<xx>/<task>.log.zst`, read with `zstdcat`), built from
the database dumps in `../run_history/dmzd-backup` by `tools/forgejo-run-index.py --archive ../run_history/dmzd-archive --dumps ../run_history/dmzd-backup`
(run it again after each purge; each purge adds its own `runs-<time>.tsv`). On 2026-12-18 it covered 509 of the run numbers the repository cites. The same day the archive itself was pruned: it keeps the logs of runs cited here, in the private audit repository or in the assistant's notes, and of every release, publish and testing-package run; the logs of 707 uncited runs and all archived artifacts (release build intermediates, whose packages are on the release pages and in the registries) were deleted. `run-index.tsv` still lists every run; its `in_archive` column says whether the log is kept. Rig detail beyond the job logs is in Loki.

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
- Node-side logs are in Loki as `{rig="dmz", host=...}`; see `credentials/` for the
  Grafana access file and ask before using it.
- The Forgejo server (git.ashbyte.com) ships forgejo, postgresql, valkey and caddy logs with `tools/alloy-forgejo.sh` (own file `dmz-forge.alloy`, beside the rig's block; Alloy itself
  is installed by `tools/alloy-add.sh --install-upstream`): `{host="git.ashbyte.com", service="forgejo"}` (or postgresql, valkey, caddy). Use it when the API is slow (the `actions/tasks` hang of 2026-11-20).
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

## The single-node lane (phase T, `rig-single-suite.yml`)

Node `clic` (control `10.77.5.175`) is the lane's coordinator and WAN-side simulator, `cli2` its LAN client (and Terraform LAN client), the DUT is `hostc` (owner, 2026-11-13; docs/ci/RIG-NETWORK.md). Phases T and U (VLAN, `suite_u.py`).
Profile: `tests/rig/single/network.json` (`DMZ_RIG_PROFILE=single`, set by the workflow). Concurrency group `rig` (hostc and cli2 are rig-2's). Design and ids `T.*`: the header of
`tests/rig/suite_t.py`. It runs, from the LAN, what no rig-1/rig-2 block can: the daemon-path apply, confirm and rollback (A-1, ids `T.AP.*`), the API
listener reached from cli2 (R-API-8, the WAN closed port probed from clic) with S-2 scope refusals, S-5 413, S-10 header limits, S-8 hostile host names, S-11 audit lines, and the Terraform
provider run FROM cli2 against `https://192.168.88.1:8443` (`T.TF.*`). Once per clic: `rig-single-provision.yml` (tools plus OpenTofu).

    export DMZ_CI_REPO=Firewallers/dmzd
    python3 -u tests/rig/ci_run.py dispatch rig-single-suite.yml --dry-run         # default input is "phases: T"
    python3 -u tests/rig/ci_run.py dispatch rig-single-suite.yml --suite "phases: T"       # or "phases: U" for the VLAN phase
    python3 -u tests/rig/ci_run.py wait RUN --jobs 8 --timeout 540                 # 8 jobs for phases T: coord, t-hostc, t-cli2, t-clic, three cleanups, stop (the build runs on clic)

hostc and cli2 belong to rig-2 too, and Forgejo serialises only inside a group: `ci_run.py` does not see a `rig` run as busy for this workflow. Check that no
`rig-suite.yml` (or mesh, perf, failover, xrig) run is active before dispatching, and do not start one while the lane runs. About 15 minutes.
`python3 tests/rig/genwf.py --profile single` writes the workflow (`--check` for the test).

## The cross-rig run (phase X, `rig-xrig-suite.yml`)

One run uses both rigs: the shared-ha rig's `sa-a`, `sa-b`, `sa-cli` (the roles hosta, hostb, cli1) and the main rig's `hostc`, `cli2`, `cliw`. The
two client nets (10.77.9.0/24 and 10.77.5.0/24) are routed to each other; the coordinator is the main rig's `cliw` (10.77.5.165), which every node job
reaches. Profile: `tests/rig/xrig/network.json` (`DMZ_RIG_PROFILE=xrig`, set by the workflow). Design and ids: the header of `tests/rig/suite_x.py`.

| Part | What it proves |
|---|---|
| `X.S2S.*` | a WireGuard site-to-site tunnel between the sa pair (endpoint: the WAN VIP) and hostc; sa-cli and cli2 reach each other over it (http, banner, a 1300-byte packet with DF), the policy denies tcp/22 |
| `X.HA.soft.*`, `X.HA.hard.*` | a soft and a hard failover of the pair under probes from both sites and through the road-warrior tunnel: each outage under phase W's limits (20 s, 30 s), the new master has a fresh handshake with hostc and with the road warrior, the primary takes the address back |
| `X.RW.*` | cli2 enrolled with `dmz-client` against the VIP, handshake, the LAN host behind the pair through the tunnel, the road-warrior policy, the same after both failovers, the peer removed at the end |

Under HA both nodes carry the same tunnel keys (R-VPN-14): the suite copies `/etc/dmz/wg` from sa-a to sa-b through the coordinator before sa-b's first
apply and again once the peers exist. That is a lab shortcut; an operator copies the files.

    export DMZ_CI_REPO=Firewallers/dmzd
    python3 -u tests/rig/ci_run.py dispatch rig-xrig-suite.yml --dry-run          # default input is "phases: X"
    python3 -u tests/rig/ci_run.py dispatch rig-xrig-suite.yml                    # only with the owner's go
    python3 -u tests/rig/ci_run.py wait RUN --jobs N --timeout 540

**Ask the owner first, every time.** The run reconfigures firewalls and clients on BOTH rigs. Its concurrency group is `rig` (the main rig's nodes), the sa
rig's own group is `rig-sa`, and `ci_run.py` checks only the repository's busy runs: make sure no `rig-sa-*` run and no other `rig-*` run is active
before dispatching, and do not start one until it has finished. A run takes about 40 minutes.

`python3 tests/rig/genwf.py --xrig` writes the workflow (`--xrig --check` for the test); `rig-suite.yml` and `rig-sa-suite.yml` are not touched by it.

The real Hurricane Electric tunnels (the `.he` scenario, phase M) are not in the repository: `tests/rig/he.json` and `HE_SA` in `tests/rig/mesh.py`
hold documentation addresses. For real runs set four Forgejo **secrets** (the two JSON values may be Forgejo **variables**, which is how they are stored today: the workflows read `vars.NAME || secrets.NAME`, so a variable wins over a stale secret of the same name, e.g. one at the organization or user level that this repository's secrets page does not list; the two update keys are secrets only):

| Name | Content |
|---|---|
| `DMZ_RIG_HE` | JSON for tunnel 1 (rig 1): the keys of `tests/rig/he.json` (`server_ipv4`, `client_ipv4_public`, `server_ipv6`, `client_ipv6`, `routed_64`, `anycast_resolver_v6`, `anycast_resolver_v4`, `endpoint_ipv4_private`) |
| `DMZ_RIG_HE_SA` | JSON for tunnel 2 (rig SA): `tunnel_id`, `username`, `server_ipv4`, `client_ipv6`, `server_ipv6`, `routed_64`, `client_ipv4_public` (and `update_url`, optional) |
| `DMZ_RIG_HE_UPDATE_KEY` | tunnel 1's update password (one line; the tunnel's "Update Key" on tunnelbroker.net). No rig phase configures a real broker update on tunnel 1 yet (rig 1 updates a stub), so nothing consumes it today; it is stored and ready. |
| `DMZ_RIG_HE_SA_UPDATE_KEY` | tunnel 2's update password. Phase M installs it on sa-a and sa-b before the first apply. A tunnel's key is never used for the other. |

`tests/rig/hesecrets.py` reads them (the environment first, then the files `/var/lib/dmz-rig/secrets/he.json`, `he-sa.json`, `he-update.secret` and `he-sa-update.secret` on a node, root, mode 0600) and, before the first apply of phase M on sa-a and sa-b, writes tunnel 2's password to `/etc/dmz/he/update.secret`, where dmzd reads it. **Never keep a secret under `/etc/dmz` on a rig node**: the rollback script (`suitelib.ROLLBACK_SH`) runs `rm -rf /etc/dmz` at the end of every phase and from the dead-man timer (this is where the files placed there on 2026-11-17 went). With `he: on` and the documentation placeholders still in place, phases B and M fail at once and say so (`H.values`, `M.he.values`); with `he: off` the same finding is information only.

## Phases that use both rigs (learned 2026-11-14)

The concurrency groups (`rig`, `rig-sa`) do not know which nodes a phase touches. The mesh (`rig-mesh-suite.yml`, phase M), cross-rig (`rig-xrig-suite.yml`), failover (`rig-failover-suite.yml`), performance and a soak that names both pairs use **sa-a, sa-b, sa-cli and sa-isp** under group `rig`. Never run any of them beside a `rig-sa-suite.yml` run: run 296 (mesh) and run 297 (rig-sa W L) overlapped and both failed for it (`barrier timed out, missing ['sa-b']`, W.SW0 macvlan). `ci_run.py dispatch` refuses the second direction only (rig dispatch while rig-sa is busy), not rig-sa dispatch while a mesh run is active. Check `ci_run.py state` of the other group first.

## The build-once probe (`rig-build-once-probe.yml`)

A probe of "build dmzd once on cliw, deliver it from there" (not run yet). `build` (label `rig1-isp`, group `rig`, because cliw is shared by rig 1 and rig 2) builds with `tests/rig/dmzd_build.py` into its own cache `/var/lib/dmz-rig/probe-cache`, writes `SHA256SUMS`, reports the build seconds and a warm or cold Go cache, and offers the files on cliw `10.77.5.165:8089` for at most 15 minutes. `deploy-hosta` and `deploy-hostb` (labels `rig1b-hosta`, `rig1b-hostb`, groups `rig-1b-hosta`, `rig-1b-hostb`) download, verify the sums, unpack **only** into `/tmp/dmzd-probe-<run id>`, run `dmzctl --version` and `dmzd --version`, print `PROBE <node> OK|FAIL ...` and delete the scratch directory; `cleanup` stops the offer. The rig 1b nodes are read-only for it: no write under `/usr`, `/etc` or `/usr/local`, no systemctl, no service. It uses no `upload-artifact` (host-mode rig runners carry no JavaScript runtime by design); the transport is HTTP from cliw, as in `rig-suite`. Dispatch (never beside an active `rig` run): `python3 -u tests/rig/ci_run.py dispatch rig-build-once-probe.yml`.
