#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The Arch packages (dmzd, dmzd-features, terraform-provider-dmz), built INSIDE an Arch container from the repository root:  build-arch.sh OUTDIR
# The same recipe as packaging/docker/Dockerfile.arch without a nested docker: makepkg refuses root, so a build user does the work. The container
# is thrown away after the job, so the checkout is handed to that user and git is told every directory is safe for it.
# Needs base-devel, go, zig (the Kea hook, R-DNSN-13) and git (the workflows' prepare step installs them).
# `-d` (no dependency check): the build user cannot install packages, so `makepkg -s` fails, and the static Go binaries need none of the runtime
# `depends` to build; base-devel, go and git are installed by the workflow as root.
set -eu
out=${1:?usage: $0 OUTDIR}
user=${BUILD_USER:-builder}
root=$(pwd)
[ -f packaging/arch/PKGBUILD ] || { echo "build-arch: run from the repository root (packaging/arch/PKGBUILD not found)" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "build-arch: run as root inside the container (it creates the build user)" >&2; exit 1; }
id "$user" >/dev/null 2>&1 || useradd -m "$user"
chown -R "$user" "$root"
su "$user" -c "git config --global --add safe.directory '*'"
# ONLY_PKG=dmzd-webbs (R-WEB-27, the out-of-cycle dmzd-webbs release) builds that one package (the PKGBUILD narrows pkgname to it); the PKGBUILD then skips the Kea hook and the Terraform provider
if [ -n "${ONLY_PKG:-}" ]; then
  su "$user" -c "cd '$root/packaging/arch' && DMZD_ONLY_PKG='$ONLY_PKG' makepkg -f --nocheck --noconfirm -d"
else
  su "$user" -c "cd '$root/packaging/arch' && makepkg -f --nocheck --noconfirm -d"
fi
# dmzd-keyring (the public signing keys) joins the set once packaging/keys/ holds them (tools/dmzd-keygen.sh); it is signed like every other file
if [ -z "${ONLY_PKG:-}" ] && [ -f packaging/keys/dmzd-keyring.asc ] && [ -f packaging/keys/dmzd-trusted ]; then
  su "$user" -c "cd '$root/packaging/arch-keyring' && makepkg -f --nocheck --noconfirm -d"
  keyring_built=1
fi
mkdir -p "$out"
cp "$root"/packaging/arch/*.pkg.tar.* "$out/"
[ -z "${keyring_built:-}" ] || cp "$root"/packaging/arch-keyring/*.pkg.tar.* "$out/"
ls -l "$out"
