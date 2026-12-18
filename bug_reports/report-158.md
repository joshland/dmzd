# report-158: a release holds one set of `.deb` files, from Debian or from Ubuntu, without saying which

**Status:** open
**Found:** 2026-12-17, review of the v2.5.9 draft (release run 1848)
**Area:** release packaging (`packaging/ci/gather.sh`, `.forgejo/workflows/release.yml`)
**Requirements:** Q-PKG-9 (Debian as a family)
**Severity:** low today (no field unit runs Debian or Ubuntu); medium once Debian 13 is a supported family

## What happens

The `other-distros` matrix builds `.deb` packages on Ubuntu and on Debian under the same names (`dmzd_<v>_amd64.deb`, `dmzd-tools_…`, `dmzd-webbs_…`,
`dmzd-features_…`). `gather.sh` copies every package found below the artifacts into one folder, so the one copied last wins; the `draft` and `draft-more`
steps each attached a different set (sizes differ), and `draft-more` replaced the first (`REPLACE_ASSETS=1`). The release holds one set, and nothing says
which distribution built it. v2.1.67 had the same four names.

## Expected

Each distribution's packages are in the release under their own names, and `SHA256SUMS` lists both.

## Fix and test

Not yet made. Name the `.deb` files with the distribution (as the rpms carry `el9`/`fc45`), or attach only one, chosen on purpose; a test of `gather.sh`
that refuses two different files with one name.
