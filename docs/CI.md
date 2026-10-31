# CI

What runs, when, and where. The one-time Forgejo settings the workflows need are in [FORGEJO-SETUP.md](FORGEJO-SETUP.md); cutting a release is in [RELEASING.md](RELEASING.md).

All three workflows run in Docker on the `docker` runner label (the one `build-packages.yml` already uses): each job starts an Arch container and runs a script from `packaging/ci/`.
The workflows stay thin; the logic is in the scripts, which you can run by hand. **Nothing here uses a rig runner**: the rig workflows (`rig-*.yml`) are dispatch-only, run on
their own labels, and a unit test (`tests/test_ci_workflows.py`) fails if a CI workflow names one of them.

| Workflow | Starts on | Does |
|---|---|---|
| `ci.yml` | push to `master`, every pull request, by hand | `check` (gofmt, vet, staticcheck, tests with `-race`), `provider` (Terraform provider vet and tests), `freshness` (`docs/TEST-MAP.md` and the generated rig workflows are current), `python` (the unit tests of the workflows and the rig tooling), `vuln` (govulncheck, **report only**), `summary` (green only when the four above are). A newer push to the same ref cancels the older run. |
| `release.yml` | push of a tag `v*`, or by hand with a tag | `verify` (tag = `v` + `internal/version/version.go`, clean checkout of that tag), `gate` (the whole regression suite), `arch` (Arch packages), `other-distros` (fedora, ubuntu, debian, centos; a failure does not stop the release), `binaries` (static linux amd64 and arm64 tarballs of the seven programs and of the Terraform provider), then `draft`: SHA256SUMS and a **DRAFT** release with every file attached. |
| `publish.yml` | the release being **published**, or by hand with a tag | downloads the release's files, checks them against SHA256SUMS, uploads them to the Firewallers generic registry and the Arch packages to the Arch registry, prints the `pacman.conf` and `curl` lines in the job summary. |

## The scripts (`packaging/ci/`)

| Script | What |
|---|---|
| `regress.sh STEP` | `check`, `provider`, `freshness`, `vuln`, `python` or `all`, run inside the Arch container from the repository root |
| `check-tag.sh TAG [--git]` | the tag must be `v` + the source version (`v1.13.0` or `v1.13.0-rc1`); `--git` adds a clean tree and tag = HEAD |
| `build-binaries.sh VERSION OUT` | the static tarballs (CGO off, version stamped, amd64 and arm64) |
| `release.sh` | `notes`, `draft`, `fetch`, `registry`, `summary` against the Forgejo API; `--dry-run` prints every write with the token masked |

`release.sh` rules: the token comes only from `DMZD_RELEASE_TOKEN` and reaches curl through a mode 0600 config file (never argv, never a log line); a published release is never modified; a file
with the same name and a different size is refused unless `REPLACE_ASSETS=1` (the registry: `REPLACE_PACKAGES=1`); it never deletes a release. Run it twice and the second run changes nothing.

## Run a step by hand

    docker run --rm -v "$PWD:/src" -w /src archlinux:latest sh packaging/ci/regress.sh check
    packaging/ci/check-tag.sh v1.13.0
    GITHUB_REPOSITORY=Firewallers/dmzd packaging/ci/release.sh --dry-run draft v1.13.0 dist-files     # no token needed: prints what it would do

## What is skipped on purpose

`tests/test_rig_dmzd.py` and two tests of `tests/test_rig_suite.py` need a built `dmzctl` under `/var/lib/dmz-rig` and the formula's `dmz` Python module. A clean container has neither, and the
tests fail the same way on a clean checkout, so `regress.sh python` skips exactly those three places (the reason is in the script). The rig itself is never run from CI.

`vuln` is report-only because govulncheck reads its database from `vuln.go.dev`: a network failure there must not fail a build. Read its log; a finding is real.

## Not verified without a real Forgejo

See the list at the end of [FORGEJO-SETUP.md](FORGEJO-SETUP.md): the `release` event delivery, the Arch registry's upload path and signing, the status-check names for branch protection, and the
exact menu paths. The workflows, the scripts and the fake-server tests are checked here; the live API calls are not.
