# Forgejo setup checklist

Everything the CI workflows need from `git.ashbyte.com`, so it can be set up without asking us. Do the items in order; each has what it is, why we need it, where to set it, how to verify it, and what
breaks without it. **Menu paths are from memory of Forgejo's UI and vary by version: where I am unsure the line says (unsure); the verify step is the real check.** What the workflows do:
[CI.md](CI.md). Cutting a release: [RELEASING.md](RELEASING.md).

Names used below: org `Firewallers`, repo `Firewallers/dmzd`, token secret `DMZD_RELEASE_TOKEN`, runner labels `docker` and `git-ci-0`.

## 1. Actions enabled (instance and repository)

- **What / why:** Forgejo Actions runs `.forgejo/workflows/*.yml`. Without it no workflow starts.
- **Instance:** `app.ini` section `[actions]`, `ENABLED = true` (the default depends on the version, so set it), then restart Forgejo.
- **Repository:** Firewallers/dmzd > Settings > Units > Overview > tick **Actions** (unsure: older versions call it "Enable Repository Actions" under Advanced settings).
- **Verify:** the repository has an **Actions** tab, and `build-packages` is listed in it.
- **Breaks without it:** no CI, no release, no publish.

## 2. Runners and labels

- **What / why:** the workflows use the labels `docker` (`ci`, `release`, `publish`, same as `build-packages.yml`) and `git-ci-0` (`packages.yml`, and the one best-effort job of `release` that builds the
  other distributions' packages). **The `docker` label's jobs need no docker CLI and no socket**: they run inside `container: archlinux:base-20261101.0.620205` (CI run 45 showed the label's default job container,
  `node:22-bookworm`, has no `docker` command). What they do need: the runner can start a job container from `archlinux:base-20261101.0.620205` (a Docker daemon on the runner host, which it already has), the container
  reaches the Arch mirrors, and `pacman` works in it (the first step installs nodejs for the JavaScript actions, git and the Go toolchain). Only the **other distributions' packages**
  (`packaging/build.sh` builds images) need a real Docker daemon and CLI in the job: that job is on `git-ci-0` and is optional.
- **Where:** a runner is registered with a token from Site Administration > Actions > Runners (instance), or the org's Settings > Actions > Runners, or the repo's. Labels are given at
  registration (`forgejo-runner register --labels ...`) and shown in that list. `build-packages.yml` already works with `docker` on `git-ci-0`, so if that run has passed, the label has Docker access.
- **If you set one up:** a label of the `host` kind (`docker:host`) runs jobs on the machine, where the Docker socket is simply there; a container label (`docker:docker://node:20-bookworm`) needs the socket
  mounted into the job container (the runner config's `container.options: -v /var/run/docker.sock:/var/run/docker.sock` and `container.valid_volumes`). (unsure which kind these two runners are)
- **Capacity:** disk for images and layers (the multi-distro build pulls five base images; allow 20 GB and prune: `docker system prune -af --filter until=168h` on a timer); the runner's job timeout
  must be above the workflow's (`release` jobs set up to 60 minutes; the runner config `runner.timeout`, default 3 h); network to `registry-1.docker.io`, the Arch mirrors, `proxy.golang.org`, and
  (for the report-only vuln job) `vuln.go.dev`; one job at a time per runner by default (`runner.capacity`), so a release (six parallel jobs) is faster with `capacity: 2` or more.
- **Verify:** dispatch `ci` (Actions > ci > Run workflow); every job leaves "Waiting" within a minute and `check` passes.
- **Breaks without it:** jobs wait forever ("Waiting for a runner"); a `container:` job that cannot start fails before its first step (image pull); `pacman` failing in the first step means the container has no network
  or the host is too old for this pacman's sandbox (a Landlock error); `docker: command not found` or `Cannot connect to the Docker daemon` can now only come from the `other-distros` job.
- **Runner probe:** do not guess, ask the runners. Dispatch `runner-probe` (Actions > runner-probe > Run workflow). It is read-only (no checkout, no secrets, no writes) and has three jobs, none of which fails
  because something is missing; read each log:

  | Job | Reads as |
  |---|---|
  | `docker-label` | the default job container of the `docker` label. `no docker CLI` is expected and fine. `no node` would also be fine here. `ACTIONS_CACHE_URL` set means the cache server may be reachable (then `actions/cache` can be added to `ci.yml`) |
  | `docker-arch` | what `ci.yml` does first. `ok: pacman works in the container` and a `go version`, `node --version` and `git --version` line mean `ci`, `release` (gate, arch, binaries, draft) and `publish` will run. A `FAILED: pacman` block is the reason otherwise (network, sandbox). `cannot create or use a build user` would break the Arch package build. The `proxy.golang.org` and `vuln.go.dev` lines say whether Go modules and the report-only vuln job can fetch |
  | `git-ci-0` | the label of the `other-distros` job. `docker client` and `server` lines and a successful `pull archlinux:base-20261101.0.620205` mean `packaging/build.sh` can build the other packages there. `no docker CLI` or a missing socket means that job cannot work: drop it from `release.yml` (the draft does not depend on it) or fix the runner. `no node` means `actions/upload-artifact` cannot run there, so even a good build loses its packages: say so and the job will be changed to attach them another way |

  A job that never leaves "Waiting for a runner" has no runner for its label: that is the answer for `git-ci-0` if it happens (cancel the run).
- **The rig runners are separate.** Labels `hosta`, `hostb`, `hostc`, `cli1`, `cli2`, `cliw` and the `sa-*` ones belong to the rig; the rig workflows use the concurrency group `rig` and are dispatch-only.
  Nothing in `ci`, `release` or `publish` uses them, and `tests/test_ci_workflows.py` fails if one does. Do not add the `docker` label to a rig runner.

## 3. Secrets and variables

- **What / why:** `DMZD_RELEASE_TOKEN` is the only secret these workflows use (`release` creates the draft with it, `publish` uploads the registries with it). `ci` uses no secret.
- **Who creates it:** a **service account** (a user such as `dmz-release`, not a person), a member of `Firewallers` with write access to `Firewallers/dmzd`, so a person leaving does not break releases.
  Sign in as it: Settings > Applications > Generate New Token. Scopes: `write:repository` (create the draft, attach files) and `write:package` (upload to the registries); add `read:organization`
  if the package upload answers 403 (unsure). Copy the token once.
- **Where:** Firewallers > Settings > Actions > Secrets > Add Secret, name `DMZD_RELEASE_TOKEN` (an org secret, shared with the repository; or Firewallers/dmzd > Settings > Actions > Secrets for one repo).
  The rig workflows already use `DMZD_CLONE_TOKEN` and the variables `DMZD_REPO` and `DMZD_GO_VERSION` the same way; those are not needed here.
- **Expiry and rotation:** Forgejo access tokens do not expire unless the version has an expiry option (unsure); put a calendar reminder at 12 months anyway. To rotate: generate a new token for the
  service account, replace the secret (same name), run `ci` once, delete the old token under Settings > Applications. A leaked token: delete it first, then replace the secret.
- **Verify:** `packaging/ci/release.sh --dry-run draft v1.13.0 <dir>` with `DMZD_RELEASE_TOKEN` exported reads the release list (a read) and prints the writes; HTTP 401 means a wrong token, 403 a missing scope.
- **Breaks without it:** `draft` and `publish` stop at "DMZD_RELEASE_TOKEN is not set"; nothing else is affected.

## 4. The `release: published` trigger

- **What / why:** `publish.yml` starts when you publish the draft, so the registries fill by themselves.
- **Where / verify:** nothing to set. Seen once: publishing v2.5.9 on Forgejo 17.0.2 (2026-12-17) started no `publish` run (report-159), so count on running it by hand.
- **If it does not start:** run it by hand: Actions > publish > Run workflow, **branch `master`** (a tag older than the report-159 fix has a form with no input field), input `tag` = the tag. The same steps run, on the tag's files. Nothing else changes.
- **Breaks without it:** the registries stay empty until you dispatch `publish` yourself.

## 5. Protected tags `v*`

- **What / why:** only the owner may create a release tag, so a tag push (which starts a build) is a deliberate act.
- **Where:** Firewallers/dmzd > Settings > Tags > Protected tags > pattern `v*`, allowed: your user (and the service account only if you want it to tag; it does not need to). (unsure of the exact label)
- **Verify:** as another member, `git push origin v9.9.9-test` is rejected; as you it is accepted (delete it after: `git push --delete origin v9.9.9-test`).
- **Breaks without it:** any user with write access can start a release build and fill a draft (still not public; you publish).

## 6. Branch protection on `master`

- **What / why:** a change reaches `master` only after `ci` is green.
- **Where:** Settings > Branches > Protected branches > add `master`: enable **status check**, list the check `ci / summary (pull_request)` (the context name is "workflow / job (event)" as far as I know;
  look at a real pull request's checks to copy it exactly) (unsure), require approvals as you like, and restrict pushes to the owner.
- **Verify:** open a pull request; it shows the `ci` checks and the merge button waits for them.
- **Breaks without it:** `ci` still runs on every push, but nothing stops a red `master`.

## 7. Package registries (generic and Arch), size limits, visibility

- **What / why:** `publish` uploads every release file to the generic registry (`.../api/packages/Firewallers/generic/dmzd/<version>/<file>`) and the Arch packages to the Arch registry (a pacman repository).
- **Enabled:** `app.ini` `[packages]` `ENABLED = true` (the default). The Arch registry exists only in recent Forgejo versions (unsure which). **Verify:** Firewallers > Packages tab exists; the
  registry help page in Site Administration lists "Arch".
- **Size limits:** `app.ini` `[packages]`: `LIMIT_TOTAL_OWNER_SIZE` (all packages of an owner) and `LIMIT_SIZE_GENERIC` (one generic file; the Arch one is probably `LIMIT_SIZE_ARCH`, unsure). The default is unlimited
  (`-1`); if you set one, a release is about 150 MB (the packages, four tarballs, the provider). A reverse proxy has its own cap: nginx `client_max_body_size 512m;` for the Forgejo vhost, or uploads fail
  with HTTP 413 even though Forgejo allows them.
- **Visibility (public downloads):** a package is as visible as its owner. The org `Firewallers` must be **Public** (org Settings > Visibility) and the repository `Firewallers/dmzd` public for the release
  links (`.../releases/download/<tag>/<file>`) to work without a login. If the org stays private, every download needs a token. (Per-package visibility in package settings, unsure.)
- **Verify:** after the smoke test: `curl -fI https://git.ashbyte.com/api/packages/Firewallers/generic/dmzd/<version>/SHA256SUMS` with no login returns 200.
- **Breaks without it:** `publish` fails at "generic: uploading ...: HTTP 404/403/413"; the release attachments still work.
- **The Arch upload path is unverified.** `release.sh` PUTs the package to `.../api/packages/Firewallers/arch/dmzd`. If the registry answers 404 or 405, read your Forgejo's Arch registry help page
  (Packages > Arch, or the Forgejo docs "Arch Package Registry") for the upload URL and set `ARCH_UPLOAD_URL` in the `publish` step environment; that is the only place to change.

## 8. The Arch registry's signing key and how users trust it

- **What / why:** pacman checks signatures. The Arch registry signs its repository database with a key the registry holds (unsure whether it creates one per owner on first upload or needs one configured).
- **Get the key:** `curl -fO https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key` (unsure of the exact path; the registry help page shows it).
- **Users trust it once:**

      sudo pacman-key --add repository.key
      sudo pacman-key --lsign-key <fingerprint>            # the fingerprint printed by: gpg --show-keys repository.key
      # /etc/pacman.conf
      [firewallers]
      SigLevel = Required DatabaseOptional
      Server = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd/$arch
      sudo pacman -Sy dmzd dmzd-features

  `SigLevel = Optional TrustAll` works without the key but checks nothing; use it only for a test. Give users the fingerprint over a second channel (the release notes).
- **Verify:** `pacman -Sy` on a clean Arch box reads the `[firewallers]` database without a signature error and `pacman -Si dmzd` shows the new version.
- **Breaks without it:** `pacman` refuses the repository ("invalid or corrupted database (PGP signature)").

## 9. Release attachment limits and allowed types

- **What / why:** the release carries `.pkg.tar.zst`, `.deb`, `.rpm`, `.tar.gz` and `SHA256SUMS` files, the largest about 20 MB each.
- **Where:** `app.ini`: `[attachment] MAX_SIZE` (MB per file; recent defaults are in the gigabytes, older ones 4) and `MAX_FILES`; `[repository.release] ALLOWED_TYPES` (empty or `*` allows all; if you list
  types, include `.zst,.deb,.rpm,.gz,` and a type for `SHA256SUMS`, which has no extension, so prefer leaving it empty). Restart Forgejo after a change. (names from memory)
- **Verify:** the draft shows every file; an upload error such as "File is not allowed" or HTTP 413 names the limit.
- **Breaks without it:** `draft` stops at "attaching <file>: HTTP 4xx".

## 10. Retention and cleanup

- **Actions artifacts:** `release` keeps the build outputs as artifacts for the `draft` job. Forgejo deletes artifacts after a retention time (default 90 days, `[actions]` setting, unsure of the key); lower it
  if disk is tight. Old job logs are cleaned by the same cron section.
- **Package versions:** Firewallers > Settings > Packages > Cleanup rules (unsure of the path): for example keep the last 10 versions of `dmzd` and remove versions older than 365 days. Never remove one a
  published release still links to.
- **Releases and drafts:** nothing deletes them automatically; delete a stale draft by hand (RELEASING.md).
- **Runner disk:** see item 2 (`docker system prune` on a timer).

## Smoke test (do this once everything above is set)

0. Dispatch `runner-probe` (item 2) and read its three logs first: it tells you which of the steps below can work at all.
1. Dispatch `ci`: Actions > ci > Run workflow on `master`. All of `check`, `provider`, `freshness`, `python`, `summary` pass (`vuln` may be red: report only).
2. Make a throw-away pre-release tag at the current version (from a clean `master`; the tag must equal `v` + `internal/version/version.go`, here `1.13.0`):

       git tag -a v1.13.0-rc1 -m "smoke test" && git push origin v1.13.0-rc1

3. Watch Actions > release: `verify`, `gate`, `arch`, `binaries`, `draft` green (`other-distros` may be red or never get a runner; `draft-more` runs only if it built).
4. Releases shows a **Draft** `v1.13.0-rc1` marked pre-release with the packages, tarballs and `SHA256SUMS`. Download one file and check it: `sha256sum -c` against `SHA256SUMS`.
5. Publish the draft. Watch for a `publish` run (item 4); if none starts, dispatch it with the tag.
6. Check both registries and the links from the job summary:

       curl -fL -o /tmp/SHA256SUMS https://git.ashbyte.com/Firewallers/dmzd/releases/download/v1.13.0-rc1/SHA256SUMS
       curl -fL -o /tmp/SHA256SUMS.generic https://git.ashbyte.com/api/packages/Firewallers/generic/dmzd/1.13.0-rc1/SHA256SUMS && cmp /tmp/SHA256SUMS /tmp/SHA256SUMS.generic
       # on an Arch box: add the [firewallers] block of item 8, then:  sudo pacman -Sy && pacman -Si dmzd

   Run `publish` a second time: it must say "identical" or "skipped" and fail nothing.
7. Clean up: delete the release, the tag (`git push --delete origin v1.13.0-rc1`) and the package versions (Firewallers > Packages).

## Not verified without a live Forgejo (check these first when something fails)

- the menu paths marked (unsure), and which Forgejo version has the Arch registry and the `release: published` Actions event;
- the Arch registry's upload URL (`ARCH_UPLOAD_URL`), whether it needs the package signature uploaded too, and where the repository key is served;
- the status-check names for branch protection;
- the app.ini key names for package and attachment limits and for artifact retention;
- that `container: image: archlinux:base-20261101.0.620205` is honoured on the `docker` label (the runner log of a job shows `Start image=archlinux:latest`; run 45 showed `Start image=node:22-bookworm` for a job without it), that `pacman -Syu` works inside it
  on this host (the probe's `docker-arch` job), and that `actions/checkout`, `upload-artifact@v3` and `download-artifact@v3` run in it once nodejs is installed;
- that the runner's cache server is reachable (no `actions/cache` is used until the probe says so, so each job downloads the Go modules again: a minute or two per job);
- whether `git-ci-0` is a host runner with a Docker daemon and whether it has node (the probe's `git-ci-0` job);
- whether `GET /api/v1/repos/.../releases` lists drafts for the service account (the script walks the pages and relies on it; with write access it should).

## Verified on git.ashbyte.com (2026-11-01, ci run 47, runner-probe run 48)

| Question | Answer |
|---|---|
| Does `container: image: archlinux:base-20261101.0.620205` work on the `docker` label? | Yes. `ci.yml` run 47: all six jobs green (check, provider, freshness, python, vuln, summary). `pacman -Syu` works in the container; JavaScript actions run once nodejs is installed. |
| Does a job on the `docker` label have a docker CLI or socket? | No (`node:22-bookworm`, root, no `/var/run/docker.sock`). Do not call `docker` from jobs on this label. |
| Network from the Arch container | proxy.golang.org and vuln.go.dev answer (200). `make vuln` works. |
| Is `git-ci-0` a host runner with Docker? | Yes: user `forgejo-runner` in the `docker` group, Docker 29.9.2 client and server, can pull `archlinux:base-20261101.0.620205` in about 11 s, 4 CPUs, 16 GB, 26 GB free. It has no node (JavaScript actions cannot run there: use plain `git fetch`, as `release.yml` does) and no Go. |
| Cache server for `actions/cache` | `ACTIONS_CACHE_URL` is set on the runner (not yet used by our workflows). |
| `release: published` event delivery | Not delivered: publishing v2.5.9 (Forgejo 17.0.2, 2026-12-17) started no `publish` run (report-159). Dispatch it by hand. |
| `workflow_dispatch` inputs in the web form | Each input needs `type:` (`string`, `choice`, ...); without it the form says "Invalid input type" and has no field (report-159). |
| Arch registry upload path, attachment limits | Still unverified: needs the release smoke test below. |
