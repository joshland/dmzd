#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install what local development of dmzd needs, on Arch Linux (the platform dmzd and CI target). From the repository root:
#
#   tools/dev-setup.sh            install what is missing (pacman through sudo), fetch the Go modules and tools, report
#   tools/dev-setup.sh --check    report only: change nothing, exit 1 when something is missing
#   tools/dev-setup.sh --upgrade  install with `pacman -Syu` (a full system upgrade) instead of `pacman -S --needed`
#
# The package list is the one CI installs (.forgejo/workflows/ci.yml, packaging/ci/regress.sh), less nodejs, which only the
# runner's JavaScript actions use. staticcheck and govulncheck are not installed system-wide: go.mod declares them as tools, and
# `go tool` builds them; this script warms that cache. Nothing here touches the rig, the credentials or ../dmz-formula.
set -eu
cd "$(dirname "$0")/.."

mode=install
case "${1:-}" in
  "") ;;
  --check) mode=check ;;
  --upgrade) mode=upgrade ;;
  -h|--help) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "usage: $0 [--check|--upgrade]" >&2; exit 2 ;;
esac

# go: compiler and `go tool`; git; base-devel: make; python, python-yaml: tools/*.py; python-pytest: tests/*.py (regress.sh python)
pkgs="go git base-devel python python-yaml python-pytest"

if ! command -v pacman >/dev/null 2>&1; then
  echo "dev-setup: no pacman; this script supports Arch Linux only." >&2
  echo "dev-setup: elsewhere install Go (the version in go.mod or newer), git, make, python3 with PyYAML and pytest by hand," >&2
  echo "dev-setup: or run the CI steps in a container: packaging/ci/regress.sh all (needs docker)." >&2
  exit 1
fi

missing=""
for p in $pkgs; do
  pacman -Q "$p" >/dev/null 2>&1 || missing="$missing $p"
done

if [ -n "$missing" ]; then
  echo "dev-setup: missing packages:$missing"
  case "$mode" in
    check) ;;
    upgrade) sudo pacman -Syu --needed --noconfirm $missing ;;
    install)
      # -S without -y: no partial upgrade against a fresh database. A 404 from the mirror means the local database is old: rerun with --upgrade.
      sudo pacman -S --needed --noconfirm $missing || {
        echo "dev-setup: pacman failed; if a mirror returned 404 the package database is stale: rerun with --upgrade" >&2
        exit 1
      }
      ;;
  esac
else
  echo "dev-setup: packages present: $pkgs"
fi

fail=0
if [ "$mode" = check ] && [ -n "$missing" ]; then
  fail=1
fi

# Go version against go.mod (Go may also fetch a newer toolchain itself when GOTOOLCHAIN allows it; say so rather than guess).
want=$(sed -n 's/^go \([0-9.]*\).*/\1/p' go.mod)
if command -v go >/dev/null 2>&1; then
  have=$(go env GOVERSION | sed 's/^go//; s/[^0-9.].*//')  # Arch reports e.g. go1.27.3-X:nodwarf5
  echo "dev-setup: go $have (go.mod wants $want)"
  if [ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -n1)" != "$want" ]; then
    echo "dev-setup: go $have is older than $want; Go will try to download go$want (GOTOOLCHAIN=$(go env GOTOOLCHAIN))" >&2
  fi
  if [ "$mode" != check ]; then
    echo "dev-setup: fetching Go modules and building the go.mod tools (staticcheck, govulncheck)"
    go mod download
    (cd terraform && go mod download)
    go tool staticcheck -version >/dev/null
    go tool govulncheck -version >/dev/null
  fi
else
  echo "dev-setup: go not on PATH" >&2
  fail=1
fi

if [ "$mode" != check ]; then
  python3 -c 'import yaml, pytest' 2>/dev/null || { echo "dev-setup: python3 cannot import yaml and pytest" >&2; fail=1; }
  command -v make >/dev/null 2>&1 || { echo "dev-setup: make not on PATH" >&2; fail=1; }
fi

# The formula is frozen and optional: only the differential tools read it.
if [ ! -d ../dmz-formula/.git ]; then
  echo "dev-setup: note: ../dmz-formula is not checked out. Not needed for make check; needed for tools/pyref.py, pyvalidate.py,"
  echo "dev-setup:       pyrender.py, pymodel.py, make testmap and make sync-reference. Clone it read-only next to this repository if you use those."
fi

if [ "$fail" = 0 ]; then
  echo "dev-setup: ready. Next: make check"
else
  echo "dev-setup: not ready (see above)" >&2
fi
exit "$fail"
