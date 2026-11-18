#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Refuse a release tag that does not match the version in the source:  check-tag.sh vX.Y.Z[-pre] [--git]
# The tag must be "v" + internal/version/version.go (VERSION_FILE overrides the path), with an optional "-<pre>" suffix (v1.13.0-rc1: a pre-release).
# TAG_PREFIX (default empty) is a prefix the tag carries before the "v", for an out-of-cycle dmzd-webbs release: TAG_PREFIX=webbs- accepts webbs-v1.13.0 (R-WEB-27).
# --git also requires a clean work tree and that the tag points at the checked-out commit.
set -eu
tag=${1:-}
[ -n "$tag" ] || { echo "usage: $0 vX.Y.Z[-pre] [--git]" >&2; exit 2; }
file=${VERSION_FILE:-internal/version/version.go}
[ -f "$file" ] || { echo "check-tag: $file not found (run from the repository root)" >&2; exit 1; }
ver=$(sed -n 's/^var Version = "\([^"]*\)".*/\1/p' "$file")
[ -n "$ver" ] || { echo "check-tag: no 'var Version = \"...\"' in $file" >&2; exit 1; }
pre=${TAG_PREFIX:-}
case "$tag" in
  "$pre"v"$ver"|"$pre"v"$ver"-[0-9A-Za-z]*) ;;
  *) echo "check-tag: tag '$tag' does not match the source version ${pre}v$ver ($file)" >&2; exit 1 ;;
esac
if [ "${2:-}" = "--git" ]; then
  [ -z "$(git status --porcelain)" ] || { echo "check-tag: the work tree is not clean" >&2; git status --short >&2; exit 1; }
  want=$(git rev-parse "$tag^{commit}" 2>/dev/null) || { echo "check-tag: tag '$tag' does not exist in this checkout" >&2; exit 1; }
  have=$(git rev-parse HEAD)
  [ "$want" = "$have" ] || { echo "check-tag: tag '$tag' ($want) is not the checked-out commit ($have)" >&2; exit 1; }
fi
echo "check-tag: $tag matches version $ver"
