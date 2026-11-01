#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Collect the release files from the downloaded artifacts and write SHA256SUMS:  gather.sh ARTIFACTDIR OUTDIR
# Takes packages (*.pkg.tar.*, *.deb, *.rpm) and tarballs (*.tar.gz) from anywhere below ARTIFACTDIR; OUTDIR is emptied first.
set -eu
art=${1:?usage: $0 ARTIFACTDIR OUTDIR}
out=${2:?usage: $0 ARTIFACTDIR OUTDIR}
[ -d "$art" ] || { echo "gather: $art is not a directory" >&2; exit 1; }
rm -rf "$out"; mkdir -p "$out"
find "$art" -type f \( -name '*.pkg.tar.*' -o -name '*.deb' -o -name '*.rpm' -o -name '*.tar.gz' \) -exec cp {} "$out/" \;
[ -n "$(ls "$out")" ] || { echo "gather: no release files below $art" >&2; exit 1; }
cd "$out"
# deterministic order, the file names only
ls | grep -v '^SHA256SUMS$' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
cat SHA256SUMS
