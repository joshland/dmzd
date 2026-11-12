#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The regression steps of CI, from the repository root:  packaging/ci/regress.sh check|provider|freshness|validators|vuln|python|all
# Two ways to run it:
#   native  (DMZD_CI_NATIVE=1): already inside an Arch container. The workflows' jobs run in `container: archlinux:base-20261101.0.620205` and set the variable,
#           so no nested docker is needed (the `docker` runner label has no docker CLI in its job container, CI run 45).
#   local   (no variable, docker present, not inside a container): re-runs itself in `docker run archlinux:base-20261101.0.620205` with the checkout mounted.
# Running it by hand inside an Arch container without the variable also works (it installs what it needs, as it always did).
# Nothing here touches the rig or needs the network beyond the package mirrors and the Go module proxy (vuln also needs vuln.go.dev).
set -eu
step=${1:-all}
if [ "${DMZD_CI_NATIVE:-}" != 1 ] && [ ! -f /.dockerenv ] && command -v docker >/dev/null 2>&1; then
  exec docker run --rm -e DMZD_CI_NATIVE=1 -v "$PWD:/src" -w /src archlinux:base-20261101.0.620205 sh packaging/ci/regress.sh "$@"
fi
# the workflow's prepare step installs the toolchain; install it here only when something is missing (a hand run, a bare container)
if ! { command -v go && command -v git && command -v python3 && command -v make && python3 -c 'import yaml, pytest'; } >/dev/null 2>&1; then
  pacman -Syu --noconfirm --needed base-devel go git python python-yaml python-pytest >/dev/null
fi
git config --global --add safe.directory "$(pwd)"

check()     { make check; }
provider()  { make check-provider; }
freshness() {
  python3 tests/rig/genwf.py --check
}
vuln()      { make vuln; }
validators() {
  pacman -S --noconfirm --needed nftables kea keepalived bird dnsdist knot-resolver
  DMZD_REQUIRE_VALIDATORS=1 go test ./internal/golden -run 'GoldenValidators_RAPPLY25' -v
}
python_tests() {
  python3 -m pytest tests -q
}
case "$step" in
  check) check ;; provider) provider ;; freshness) freshness ;; validators) validators ;; vuln) vuln ;; python) python_tests ;;
  all) check; provider; freshness; python_tests ;;
  *) echo "usage: $0 check|provider|freshness|validators|vuln|python|all" >&2; exit 2 ;;
esac
