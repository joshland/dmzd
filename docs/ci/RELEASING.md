# Releasing

A release is a tag. Nothing becomes public until you publish the draft. One-time setup first: [FORGEJO-SETUP.md](FORGEJO-SETUP.md). What runs: [CI.md](CI.md).

## Cut a release

1. The version is in one place, `internal/version/version.go`. Bump it in the commit that earns the bump (CLAUDE.md, Versioning) and let `ci` go green on `master`.
2. Tag exactly `v` + that version and push the tag (protected tags: only the owner can):

       git tag -a v1.13.0 -m "dmzd 1.13.0"
       git push origin v1.13.0

   A pre-release is `v1.13.0-rc1` (same version number, a suffix); its draft is marked pre-release. A tag that does not match the source is refused by `verify` before anything is built.
3. Watch Actions > `release`. When it is green, **Releases** has a **Draft** for the tag: notes from the commit log since the previous tag, and every file attached (Arch, Fedora, Ubuntu, Debian and CentOS
   packages if they built, the static tarballs, the Terraform provider, `SHA256SUMS`).
4. Review the draft: the file list, the notes (edit them in the UI; a re-run keeps your edits only until it refreshes the notes, so edit last), `SHA256SUMS` against a download you trust.
5. **Sign** the draft on your own machine (docs/ci/signing/PLAN.md): `packaging/ci/sign-release.sh vX.Y.Z`. It signs the packages and `SHA256SUMS` with your hardware-held release key and attaches the signatures to the draft. `publish` refuses an unsigned release.
6. **Publish** the release in the UI. That starts `publish`, which verifies your signature, then fills the generic and Arch registries. Read its job summary: it has the `pacman.conf` and `curl` lines to give to users.

## A dmzd-webbs release on its own (R-WEB-27)

When only the web bootstrap changed and the full release is not due, tag `webbs-v` + the version in `internal/version/version.go` and push the tag:

    git tag -a webbs-v1.40.31 -m "dmzd-webbs 1.40.31"
    git push origin webbs-v1.40.31

`release-webbs` vets, builds and tests `internal/webbs` and `cmd/dmzd-webbs`, builds the one Arch package (`dmzd-webbs-<version>-1-x86_64.pkg.tar.zst`) and leaves a **draft** with it and `SHA256SUMS`. Review the draft as above, check `SHA256SUMS` against the download, `pacman -U` the package. It does not start the full `release`. Sign the draft with `packaging/ci/sign-release.sh webbs-vX.Y.Z`; publishing it runs `publish`, which verifies the signatures and uploads the Arch package (only) to the stable group. The next full release carries the same code under its own version.

## Re-run

- `release` can be run again for the same tag (Actions > release > Run workflow, tag `v1.13.0`) while the release is still a draft: it refreshes the notes and attaches only what is missing. A file that
  changed is refused; set `REPLACE_ASSETS=1` in the workflow's `draft` step environment only when you mean it.
- `publish` can be run again (Actions > publish > Run workflow, tag): files already in the registry are skipped when identical and refused when they differ; the Arch registry never replaces a version
  (delete it by hand first).
- If the `release: published` event is not delivered by your Forgejo, run `publish` by hand after publishing.

## Roll back

Everything is deleted by hand, on purpose; the scripts never delete a release.

- Not published yet: delete the draft in Releases and the tag (`git push --delete origin v1.13.0`, `git tag -d v1.13.0`), fix, tag again.
- Published: unpublish by editing the release back to a draft, then as above. Registry files: Org > Packages > the package > Delete the version (generic `dmzd`, Arch `dmzd`). A tag that users have
  already downloaded is better replaced by the next patch version than by moving it.

## Checks that guard a release

`verify` (tag = source version, clean checkout), the `gate` (the full regression suite), SHA256SUMS verified before the upload and again before the registries, a draft that only the owner can publish, and your signature on every package and on `SHA256SUMS`, checked against the pinned key before any registry is touched.
