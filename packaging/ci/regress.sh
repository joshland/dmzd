#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The regression steps of CI, from the repository root:  packaging/ci/regress.sh check|provider|freshness|validators|vuln|python|fuzz|all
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
if ! { command -v go && command -v zig && command -v git && command -v python3 && command -v make && python3 -c 'import yaml, pytest'; } >/dev/null 2>&1; then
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
# A-4b: every Go fuzz target (a `func FuzzX(f *testing.F)` in a _test.go file) runs for $DMZD_FUZZTIME (default 1m). A crasher fails the step and is written under the
# package's testdata/fuzz/ (commit it as the regression seed). The seeds already run in `make check`; this is the search.
fuzz() {
  fuzztime=${DMZD_FUZZTIME:-1m}
  list=$(mktemp)
  grep -rn --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*(f \*testing.F)' internal cmd | while IFS= read -r hit; do
    file=${hit%%:*}
    name=$(printf '%s' "$hit" | sed 's/^[^:]*:[0-9]*:func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/')
    echo "$(dirname "$file") $name"
  done > "$list"
  [ -s "$list" ] || { echo "no fuzz targets found" >&2; exit 1; }
  while read -r pkg name; do
    echo "== fuzz $name in ./$pkg for $fuzztime"
    go test -run '^$' -fuzz "^$name\$" -fuzztime "$fuzztime" "./$pkg"
  done < "$list"
}
# A-4c: the netns tier (internal/netns, R-FW-39). Needs a privileged container; DMZD_REQUIRE_NETNS=1 turns the tests' clean skip into a failure.
netns() {
  pacman -S --noconfirm --needed nftables iproute2 conntrack-tools
  DMZD_REQUIRE_NETNS=1 go test -count=1 -v ./internal/netns
}
# the webbs browser tests (R-WEB-16 import in WebAssembly, R-WEB-17 and R-WEB-24 the form script, paired): headless Chromium over the DevTools protocol. As root in a container
# Chromium needs --no-sandbox (the scripts add it for uid 0 only). DMZD_REQUIRE_BROWSER=1 makes a missing browser a failure instead of a skip.
webbs() {
  pacman -S --noconfirm --needed chromium nodejs
  DMZD_REQUIRE_BROWSER=1 go test -count=1 -v -run 'Browser' ./internal/webbs
}
python_tests() {
  python3 -m pytest tests -q
}
case "$step" in
  check) check ;; provider) provider ;; freshness) freshness ;; validators) validators ;; vuln) vuln ;; python) python_tests ;; fuzz) fuzz ;; netns) netns ;; webbs) webbs ;;
  all) check; provider; freshness; python_tests ;;
  *) echo "usage: $0 check|provider|freshness|validators|vuln|python|fuzz|netns|webbs|all" >&2; exit 2 ;;
esac
