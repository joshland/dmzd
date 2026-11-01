#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The regression steps of CI, from the repository root:  packaging/ci/regress.sh check|provider|freshness|vuln|python|all
# Two ways to run it:
#   native  (DMZD_CI_NATIVE=1): already inside an Arch container. The workflows' jobs run in `container: archlinux:latest` and set the variable,
#           so no nested docker is needed (the `docker` runner label has no docker CLI in its job container, CI run 45).
#   local   (no variable, docker present, not inside a container): re-runs itself in `docker run archlinux:latest` with the checkout mounted.
# Running it by hand inside an Arch container without the variable also works (it installs what it needs, as it always did).
# Nothing here touches the rig or needs the network beyond the package mirrors and the Go module proxy (vuln also needs vuln.go.dev).
set -eu
step=${1:-all}
if [ "${DMZD_CI_NATIVE:-}" != 1 ] && [ ! -f /.dockerenv ] && command -v docker >/dev/null 2>&1; then
  exec docker run --rm -e DMZD_CI_NATIVE=1 -v "$PWD:/src" -w /src archlinux:latest sh packaging/ci/regress.sh "$@"
fi
# the workflow's prepare step installs the toolchain; install it here only when something is missing (a hand run, a bare container)
if ! { command -v go && command -v git && command -v python3 && command -v make && python3 -c 'import yaml, pytest'; } >/dev/null 2>&1; then
  pacman -Syu --noconfirm --needed base-devel go git python python-yaml python-pytest >/dev/null
fi
git config --global --add safe.directory "$(pwd)"

check()     { make check; }
provider()  { make check-provider; }
freshness() {
  # docs/TEST-MAP.md is generated from the formula's spec, which lives in a sibling repository that moves on its own: without it the check cannot say
  # anything, so it is skipped with a notice (make check and make testmap on a workstation keep it honest).
  if [ -d ../dmz-formula/docs/spec ]; then
    python3 tools/testmap.py --check
  else
    echo "::notice::testmap --check skipped: ../dmz-formula/docs/spec is not checked out here"
  fi
  python3 tests/rig/genwf.py --check
}
vuln()      { make vuln; }
python_tests() {
  # test_rig_dmzd.py and the two deselected tests need a built dmzctl under /var/lib/dmz-rig and the formula's `dmz` Python module, which a
  # clean container does not have (they fail the same way on a clean checkout); everything else in tests/ runs.
  python3 -m pytest tests -q --ignore=tests/test_rig_dmzd.py \
    --deselect tests/test_rig_suite.py::Configs::test_every_generated_config_validates \
    --deselect tests/test_rig_suite.py::SpoofProbes::test_the_rendered_chain_matches_these_patterns
}
case "$step" in
  check) check ;; provider) provider ;; freshness) freshness ;; vuln) vuln ;; python) python_tests ;;
  all) check; provider; freshness; python_tests ;;
  *) echo "usage: $0 check|provider|freshness|vuln|python|all" >&2; exit 2 ;;
esac
