#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# dmzd-tools for Debian/Ubuntu (.deb) and Fedora/CentOS/RHEL (.rpm), from the static Go binaries:  build-tools-pkgs.sh VERSION BUILD OUTDIR
# The workstation side only (owner, 2026-11-25: "we want to at least have dmzd-tools available for the other linuxes"): dmzctl, dmz-mcp, their
# bash completions, the docs and the dmzd-gateway skill, as the Arch package_dmzd-tools has them. Not the box-only files (the console message,
# the installer shell, dmz-provision-resume.service): a box runs Arch (docs/install/INSTALL.md).
# BUILD numbers a testing build: deb version VERSION~tBUILD and rpm release 0.BUILD, both below a later real release of VERSION; BUILD 0 means
# a release (deb VERSION, rpm release 1). ARCHES (default "amd64 arm64"). The .deb is assembled with ar and tar (no dpkg); the .rpm needs
# rpmbuild (Arch: rpm-tools) and is skipped with a notice when it is missing, unless NEED_RPM=1.
# Run from the repository root. Writes OUTDIR/dmzd-tools_<ver>_<arch>.deb and OUTDIR/dmzd-tools-<ver>-<rel>.<rpmarch>.rpm.
set -eu
ver=${1:?usage: $0 VERSION BUILD OUTDIR}
build=${2:?usage: $0 VERSION BUILD OUTDIR}
out=${3:?usage: $0 VERSION BUILD OUTDIR}
case "$build" in *[!0-9]*) echo "build-tools-pkgs.sh: BUILD must be a number" >&2; exit 2 ;; esac
if [ "$build" = 0 ]; then debver=$ver; rpmrel=1; else debver="$ver~t$build"; rpmrel="0.$build"; fi
mkdir -p "$out"; out=$(cd "$out" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
root=$(pwd)
ldflags="-s -w -X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=$ver"
desc="dmzctl and dmz-mcp, the dmzd-gateway skill and docs: the client side of dmzd, without the daemon"
host=$(go env GOARCH)

# stage ARCH DIR: the installed tree
stage() {
  a=$1; d=$2; b="$work/bin-$a"; mkdir -p "$b"
  for p in dmzctl dmz-mcp; do CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "$ldflags" -o "$b/$p" "./cmd/$p"; done
  install -Dm755 "$b/dmzctl" "$d/usr/bin/dmzctl"
  install -Dm755 "$b/dmz-mcp" "$d/usr/bin/dmz-mcp"
  # completions (R-CLI-69) come from a binary this host can run: the text does not depend on the architecture
  hb="$work/bin-$host"; [ -x "$hb/dmzctl" ] || { mkdir -p "$hb"; for p in dmzctl dmz-mcp; do CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "$hb/$p" "./cmd/$p"; done; }
  mkdir -p "$d/usr/share/bash-completion/completions"
  "$hb/dmzctl" completion bash > "$d/usr/share/bash-completion/completions/dmzctl"
  "$hb/dmz-mcp" completion bash > "$d/usr/share/bash-completion/completions/dmz-mcp"
  install -Dm644 LICENSE "$d/usr/share/doc/dmzd-tools/copyright"
  install -Dm644 README.md "$d/usr/share/doc/dmzd-tools/README.md"
  install -Dm644 docs/admin/MCP.md "$d/usr/share/doc/dmzd-tools/MCP.md"
  mkdir -p "$d/usr/share/dmzd-tools/skills"; cp -r skills/dmzd-gateway "$d/usr/share/dmzd-tools/skills/"
  find "$d" -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
  chmod 755 "$d/usr/bin/dmzctl" "$d/usr/bin/dmz-mcp" "$d"/usr/share/dmzd-tools/skills/dmzd-gateway/scripts/*.sh
}

have_rpm=1
command -v rpmbuild >/dev/null 2>&1 || have_rpm=0
if [ "$have_rpm" = 0 ]; then
  [ "${NEED_RPM:-0}" = 1 ] && { echo "build-tools-pkgs.sh: rpmbuild not found (Arch: pacman -S rpm-tools)" >&2; exit 1; }
  echo "build-tools-pkgs.sh: rpmbuild not found: no .rpm (NEED_RPM=1 makes this an error)" >&2
fi

for a in ${ARCHES:-amd64 arm64}; do
  case $a in amd64) ra=x86_64 ;; arm64) ra=aarch64 ;; *) echo "build-tools-pkgs.sh: unknown arch $a" >&2; exit 2 ;; esac
  d="$work/root-$a"; stage "$a" "$d"

  # .deb: debian-binary, control.tar.gz, data.tar.gz in that order (dpkg requires it)
  k="$work/deb-$a"; mkdir -p "$k"
  size=$(du -sk "$d" | cut -f1)
  (cd "$d" && find . -type f | sed 's#^\./##' | LC_ALL=C sort | xargs md5sum) > "$k/md5sums"
  cat > "$k/control" <<EOF
Package: dmzd-tools
Version: $debver
Architecture: $a
Maintainer: Firewallers <Firewallers@noreply.git.ashbyte.com>
Installed-Size: $size
Depends: openssh-client
Section: admin
Priority: optional
Homepage: https://git.ashbyte.com/Firewallers/dmzd
Description: $desc
 Static binaries; the daemon (dmzd) runs on an Arch box. Nothing runs here and
 no service is enabled. The Claude Code skill is in /usr/share/dmzd-tools/skills.
EOF
  deb="$out/dmzd-tools_${debver}_$a.deb"; rm -f "$deb"
  (cd "$k" && echo 2.0 > debian-binary \
    && tar --owner=0 --group=0 --numeric-owner --sort=name -czf control.tar.gz control md5sums \
    && tar --owner=0 --group=0 --numeric-owner --sort=name -czf data.tar.gz -C "$d" . \
    && ar rc "$deb" debian-binary control.tar.gz data.tar.gz)

  # .rpm: the staged tree as it is; no debuginfo, no strip (the binaries are already stripped static Go)
  [ "$have_rpm" = 1 ] || continue
  t="$work/rpm-$a"; mkdir -p "$t"
  {
    echo "%global debug_package %{nil}"; echo "%global __strip /bin/true"; echo "%global _build_id_links none"; echo "%define __os_install_post %{nil}"
    echo "Name: dmzd-tools"; echo "Version: $ver"; echo "Release: $rpmrel"; echo "Summary: $desc"
    echo "License: GPL-2.0-only"; echo "URL: https://git.ashbyte.com/Firewallers/dmzd"; echo "Requires: openssh-clients"; echo "AutoReqProv: no"
    echo "%description"; echo "Static binaries; the daemon (dmzd) runs on an Arch box. Nothing runs here and no service is enabled."
    echo "%install"; echo "mkdir -p %{buildroot}"; echo "cp -a $d/. %{buildroot}/"
    echo "%files"
    (cd "$d" && find ./usr/share/dmzd-tools ./usr/share/doc/dmzd-tools -type d | sed 's#^\.#%dir #' | LC_ALL=C sort)
    (cd "$d" && find . -type f | sed 's#^\.##' | LC_ALL=C sort)
  } > "$t/dmzd-tools.spec"
  rpmbuild --quiet --define "_topdir $t" --define "_rpmdir $out" --define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
    --target "$ra-linux" -bb "$t/dmzd-tools.spec" >"$t/log" 2>&1 || { cat "$t/log" >&2; exit 1; }
done
ls -l "$out"
