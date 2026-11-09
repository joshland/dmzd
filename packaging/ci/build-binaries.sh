#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Static release tarballs, run INSIDE the Arch container from the repository root:  build-binaries.sh VERSION OUTDIR
# CGO off, the version stamped (-X internal/version.Version), linux/amd64 and linux/arm64 (Go cross-compiles pure Go; no new dependency).
# Writes dmzd-VERSION-linux-ARCH.tar.gz (the programs, LICENSE, README.md) and terraform-provider-dmz-VERSION-linux-ARCH.tar.gz.
set -eu
ver=${1:?usage: $0 VERSION OUTDIR}
out=${2:?usage: $0 VERSION OUTDIR}
mkdir -p "$out"
progs="dmzctl dmzd dmz-client dmz-vpn dmz-ha-guard dmz-setup dmzd-witness dmz-mcp"
ldflags="-s -w -X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=$ver"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for arch in amd64 arm64; do
  d="$work/dmzd-$ver-linux-$arch"; mkdir -p "$d"
  for p in $progs; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$ldflags" -o "$d/$p" "./cmd/$p"
  done
  cp LICENSE README.md "$d/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/dmzd-$ver-linux-$arch.tar.gz" "dmzd-$ver-linux-$arch"
  t="$work/terraform-provider-dmz-$ver-linux-$arch"; mkdir -p "$t"
  (cd terraform && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$t/terraform-provider-dmz_v$ver" ./cmd/terraform-provider-dmz)
  cp LICENSE "$t/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/terraform-provider-dmz-$ver-linux-$arch.tar.gz" "terraform-provider-dmz-$ver-linux-$arch"
done
ls -l "$out"
