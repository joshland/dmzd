# CI

What runs, when, and where. The one-time Forgejo settings the workflows need are in [FORGEJO-SETUP.md](FORGEJO-SETUP.md); cutting a release is in [RELEASING.md](RELEASING.md).

All three workflows run on the `docker` runner label (the one `build-packages.yml` already uses). Each job that builds runs **inside** an Arch container (`container: archlinux:base-20261101.0.620205`), so nothing starts a
nested docker: the label's default job container has no `docker` command (CI run 45 failed on exactly that). The first step of such a job installs nodejs (the JavaScript actions run in the container), git and
the Go toolchain with pacman, then the checkout and a script from `packaging/ci/` run. The only job that needs a real Docker daemon is the optional `other-distros` one (fedora, ubuntu, debian, centos), which is
on the `git-ci-0` label and is best effort. What each runner label can do is found by dispatching `runner-probe` (read-only). The workflows stay thin; the logic is in the scripts, which you can run by hand. **Nothing here uses a rig runner**: the rig workflows (`rig-*.yml`) are dispatch-only, run on
their own labels, and a unit test (`tests/test_ci_workflows.py`) fails if a CI workflow names one of them.

| Workflow | Starts on | Does |
|---|---|---|
| `ci.yml` | push to `master`, every pull request, by hand | `check` (gofmt, vet, staticcheck, tests with `-race`), `provider` (Terraform provider vet and tests), `freshness` (`docs/TEST-MAP.md` and the generated rig workflows are current), `python` (the unit tests of the workflows and the rig tooling), `vuln` (govulncheck, **report only**), `summary` (green only when the four above are). A newer push to the same ref cancels the older run. |
| `release.yml` | push of a tag `v*`, or by hand with a tag | `verify` (tag = `v` + `internal/version/version.go`, clean checkout of that tag), `gate` (the whole regression suite), `arch` (Arch packages), `other-distros` (fedora, ubuntu, debian, centos, on `git-ci-0`; best effort: nothing waits for it), `binaries` (static linux amd64 and arm64 tarballs of the seven programs and of the Terraform provider), then `draft`: SHA256SUMS and a **DRAFT** release with the Arch packages and tarballs attached, and `draft-more` when the other distributions built. |
| `runner-probe.yml` | by hand only | read-only: what the `docker` and `git-ci-0` runner labels have (OS, user, node, docker, go, disk, memory, pacman in an Arch container); no secrets, no checkout, no writes |
| `publish.yml` | the release being **published**, or by hand with a tag | downloads the release's files, checks them against SHA256SUMS, uploads them to the Firewallers generic registry and the Arch packages to the Arch registry, prints the `pacman.conf` and `curl` lines in the job summary. |

## The scripts (`packaging/ci/`)

| Script | What |
|---|---|
| `regress.sh STEP` | `check`, `provider`, `freshness`, `validators`, `vuln`, `python`, `fuzz`, `netns` (A-4c, the privileged netns job: its own dispatch-only workflow `ci-netns.yml`, not in ci.yml, because the docker runner cannot run it) or `all`, from the repository root. In CI the job is already in the Arch container and sets `DMZD_CI_NATIVE=1` (native); run by hand on a host with docker, it re-runs itself in `docker run archlinux:base-20261101.0.620205` |
| `build-arch.sh OUT` | the Arch packages inside an Arch container, as a build user (`makepkg` refuses root); the Dockerfile's recipe without nested docker |
| `gather.sh ARTIFACTS OUT` | collects the packages and tarballs from the downloaded artifacts and writes `SHA256SUMS` (sorted, checkable) |
| `check-tag.sh TAG [--git]` | the tag must be `v` + the source version (`v1.13.0` or `v1.13.0-rc1`); `--git` adds a clean tree and tag = HEAD |
| `build-binaries.sh VERSION OUT` | the static tarballs (CGO off, version stamped, amd64 and arm64) |
| `release.sh` | `notes`, `draft`, `fetch`, `registry`, `summary` against the Forgejo API; `--dry-run` prints every write with the token masked |

`release.sh` rules: the token comes only from `DMZD_RELEASE_TOKEN` and reaches curl through a mode 0600 config file (never argv, never a log line); a published release is never modified; a file
with the same name and a different size is refused unless `REPLACE_ASSETS=1` (the registry: `REPLACE_PACKAGES=1`); it never deletes a release. Run it twice and the second run changes nothing.

## Run a step by hand

    packaging/ci/regress.sh check                    # on a host with docker: runs itself in an Arch container
    docker run --rm -e DMZD_CI_NATIVE=1 -v "$PWD:/src" -w /src archlinux:base-20261101.0.620205 sh packaging/ci/regress.sh check     # the same, spelled out
    packaging/ci/check-tag.sh v1.13.0
    GITHUB_REPOSITORY=Firewallers/dmzd packaging/ci/release.sh --dry-run draft v1.13.0 dist-files     # no token needed: prints what it would do

## What is skipped on purpose

`tests/test_rig_dmzd.py` and two tests of `tests/test_rig_suite.py` need a built `dmzctl` under `/var/lib/dmz-rig` and the formula's `dmz` Python module. A clean container has neither, and the
tests fail the same way on a clean checkout, so `regress.sh python` skips exactly those three places (the reason is in the script). The rig itself is never run from CI.

**Release jobs.** `draft` needs `verify`, `gate`, `arch` and `binaries` only: it makes the DRAFT release from the Arch packages and the tarballs even when the other distributions fail or have no runner. If
`other-distros` did build, `draft-more` rewrites `SHA256SUMS` for the whole set and refreshes the same draft (`REPLACE_ASSETS=1`, only ever on a draft); if not, it is skipped. The Go module and build caches live **on the CI node**, not in Forgejo's cache server (unverified, see FORGEJO-SETUP.md): `packaging/ci/prepare-ci-node.sh` (run as root on each CI node) creates `/srv/ci-cache/gomod` and `/srv/ci-cache/gobuild`, prints the `config.yaml` lines that bind-mount them into every job container (`container.options` and `valid_volumes`), builds the CI image from `packaging/ci/Dockerfile.ci` (the toolchain every job otherwise installs with `pacman -Syu`) and checks all of it. Without the runner change a job downloads the modules again; with it, jobs share the caches (Go locks them, so `runner.capacity` above 1 is safe). **Docker is installed only on the docker CI node, and only with `--docker`** (container jobs need it; the rig nodes run host-mode jobs and never have it): the script refuses its changing steps on a rig node, and `tools/ci-setup.sh` has no docker in any rig role.

`vuln` is report-only because govulncheck reads its database from `vuln.go.dev`: a network failure there must not fail a build. Read its log; a finding is real.

## Registry signature probe

`.forgejo/workflows/registry-sig-probe.yml` is a dispatch-only, one-job probe (`docker` runner, 10 minutes, its own concurrency group) that learns how the Forgejo registry accepts a
`.pkg.tar.zst` and its `.sig` (`release.sh` gets `HTTP 400: not supported compression` for the `.sig`). It builds a tiny valid package `dmzd-sigprobe` and signs it with a throwaway key made in the job
(no repository secret signs anything), then tries the variants `arch-pkg-only` (does the server serve a `.sig` and `.db` itself), `arch-sig-after`, `arch-sig-named-path`, `arch-sig-octet`,
`arch-multipart` (`UNVERIFIED`: no documented endpoint), `generic` and `release-asset`, and prints `VARIANT <name> <HTTP code> <body>` lines and a `SUMMARY variant -> code` table. Input `variants`
(default `all`, a comma list) picks some; input `repo` (default `dmzd-sigprobe`) is the scratch Arch group and the job refuses `dmzd`, `dmzd-testing` and empty.

It writes only to the scratch Arch group `dmzd-sigprobe`, the generic package `dmzd-sigprobe` and a draft release with the tag `sigprobe-<run id>`, and deletes all of them afterwards (`CLEANUP <what> <code>`
lines, best effort). It never touches `dmzd` or `dmzd-testing`. Dispatch: `python3 -u tests/rig/ci_run.py dispatch registry-sig-probe.yml` (on request only).

## Debian and RPM registry probe

`.forgejo/workflows/registry-deb-rpm-probe.yml` is the same kind of probe for the Debian and RPM registries (dispatch-only, `docker` runner, 10 minutes, its own concurrency group), to learn how they take
packages and what they sign before `release.sh` uploads deb/rpm and the clients' trust is designed. Variants (input `variants`, default `all`): `deb` (hand-built `.deb`, PUT, the same file again, a bare `.asc`/`.sig`,
`repository.key` fingerprint and user id, `dists/<dist>/Release`, `InRelease`, `Release.gpg`, `Packages`, `gpg --verify` of both with the downloaded key), `rpm` (rpmbuild, one unsigned and one `rpmsign`-signed package with a
throwaway key made in the job, PUT of each and of a bare `.rpm.sig`, `repomd.xml`, `repomd.xml.asc`, the `.repo` text, `repository.key`, verification, and whether the signed RPM keeps its signature when downloaded back) and
`keys` (the Arch `repository.key`). The `SUMMARY` says whether the Debian and RPM keys equal the Arch key `22D333108EE6BE1EA7A4A4214480564A7CB251A9`. Unverified endpoints are marked `UNVERIFIED` in the variant
name: the rpmsign invocation, the rpm package download path and the rpm package delete path.

It writes only the Debian distribution `<suffix>-deb` with component `<suffix>` and the RPM group `<suffix>/el9` (input `suffix`, default `sigprobe`; real names such as trixie, noble, bookworm, el9, fc43,
`dmzd` and an empty or odd value are refused), packages `dmzd-sigprobe` and `dmzd-sigprobe-signed`. It deletes them afterwards (`CLEANUP <what> <code>`) and lists what it could not delete, to remove by hand in the
Forgejo UI. Dispatch: `python3 -u tests/rig/ci_run.py dispatch registry-deb-rpm-probe.yml` (on request only).

## Not verified without a real Forgejo

See the list at the end of [FORGEJO-SETUP.md](FORGEJO-SETUP.md): the `release` event delivery, the Arch registry's upload path and signing, the status-check names for branch protection, and the
exact menu paths. The workflows, the scripts and the fake-server tests are checked here; the live API calls are not.
