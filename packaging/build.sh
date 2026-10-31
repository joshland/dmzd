#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the packages of one distribution (or all) in a container:  packaging/build.sh arch|debian|ubuntu|fedora|centos|all
# DOCKER=podman to use podman; OUT=dir for the output root (default ./dist; the packages land in $OUT/<distro>/).
set -eu
cd "$(dirname "$0")/.."
if [ -z "${DOCKER:-}" ]; then
  if command -v docker >/dev/null 2>&1; then DOCKER=docker; elif command -v podman >/dev/null 2>&1; then DOCKER=podman; else echo "build.sh: neither docker nor podman found" >&2; exit 1; fi
fi
OUT=${OUT:-$PWD/dist}
[ $# -eq 1 ] || { echo "usage: $0 arch|debian|ubuntu|fedora|centos|all" >&2; exit 2; }
targets=$1
[ "$1" = all ] && targets="arch"   # Arch is the only supported platform (owner, 2026-10-30); the others build when named, but are not maintained
for t in $targets; do
  [ -f "packaging/docker/Dockerfile.$t" ] || { echo "build.sh: unknown target $t" >&2; exit 2; }
  mkdir -p "$OUT/$t"
  $DOCKER build -f "packaging/docker/Dockerfile.$t" -t "dmzd-pkg-$t" .
  $DOCKER run --rm -v "$OUT/$t:/out" "dmzd-pkg-$t"
  echo "== $t"; ls -l "$OUT/$t"
done
