#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The lease witness as its own package (WITNESS-PLAN slice p1, R-SW-29): dmzd-witness, its unit and its docs, for the small box that runs it (a VM, a Pi, an embedded
# device), without the daemon:  build-witness-pkgs.sh VERSION BUILD OUTDIR
# Static Go binaries (CGO off; the witness is standard library only), cross-compiled here: .deb for amd64, arm64 and armhf (ARM v7); a tarball for those and
# for armv6 (the first Pi), which has no package. The .deb is assembled with ar and tar (no dpkg), as dmzd-tools is (build-tools-pkgs.sh).
# BUILD numbers a testing build: deb version VERSION~tBUILD; BUILD 0 means a release (deb VERSION). ARCHES (default "amd64 arm64 armhf"), TARBALLS (default
# "amd64 arm64 armv7 armv6"). Run from the repository root. Writes OUTDIR/dmzd-witness_<ver>_<arch>.deb and OUTDIR/dmzd-witness-<ver>-linux-<arch>.tar.gz.
# The package conflicts with dmzd: the dmzd package ships the same binary and unit, and a witness is not a node.
set -eu
ver=${1:?usage: $0 VERSION BUILD OUTDIR}
build=${2:?usage: $0 VERSION BUILD OUTDIR}
out=${3:?usage: $0 VERSION BUILD OUTDIR}
case "$build" in *[!0-9]*) echo "build-witness-pkgs.sh: BUILD must be a number" >&2; exit 2 ;; esac
if [ "$build" = 0 ]; then debver=$ver; else debver="$ver~t$build"; fi
mkdir -p "$out"; out=$(cd "$out" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
ldflags="-s -w -X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=$ver"
desc="dmzd lease witness: grants the shared-WAN lease to one node of an HA pair at a time"

# gobuild GOARCH GOARM OUTFILE: GOARM empty outside ARM
gobuild() {
  CGO_ENABLED=0 GOOS=linux GOARCH=$1 GOARM=${2:-} go build -trimpath -ldflags "$ldflags" -o "$3" ./cmd/dmzd-witness
}

# stage BINARY DIR: the installed tree
stage() {
  d=$2
  install -Dm755 "$1" "$d/usr/bin/dmzd-witness"
  install -Dm644 packaging/arch/dmzd-witness.service "$d/usr/lib/systemd/system/dmzd-witness.service"
  install -Dm644 LICENSE "$d/usr/share/doc/dmzd-witness/copyright"
  install -Dm644 docs/admin/WITNESS.md "$d/usr/share/doc/dmzd-witness/WITNESS.md"
  install -Dm644 packaging/witness/witness.env.example "$d/usr/share/doc/dmzd-witness/witness.env.example"
  find "$d" -type d -exec chmod 755 {} +
}

for a in ${ARCHES:-amd64 arm64 armhf}; do
  case $a in amd64) ga=amd64; arm= ;; arm64) ga=arm64; arm= ;; armhf) ga=arm; arm=7 ;; *) echo "build-witness-pkgs.sh: unknown arch $a" >&2; exit 2 ;; esac
  b="$work/bin-$a"; gobuild "$ga" "$arm" "$b"
  d="$work/root-$a"; stage "$b" "$d"
  k="$work/deb-$a"; mkdir -p "$k"
  size=$(du -sk "$d" | cut -f1)
  (cd "$d" && find . -type f | sed 's#^\./##' | LC_ALL=C sort | xargs md5sum) > "$k/md5sums"
  cat > "$k/control" <<EOF
Package: dmzd-witness
Version: $debver
Architecture: $a
Maintainer: Firewallers <Firewallers@noreply.git.ashbyte.com>
Installed-Size: $size
Conflicts: dmzd
Section: admin
Priority: optional
Homepage: https://git.ashbyte.com/Firewallers/dmzd
Description: $desc
 One static binary and its systemd unit, for a small box that is neither node of
 the pair. Nothing is enabled: put the pair's witness key in
 /etc/dmz/ha/witness.key, write /etc/dmz/witness.env (see the example in
 /usr/share/doc/dmzd-witness), then enable the dmzd-witness unit.
EOF
  cat > "$k/postinst" <<'EOF'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
exit 0
EOF
  chmod 755 "$k/postinst"
  deb="$out/dmzd-witness_${debver}_$a.deb"; rm -f "$deb"
  (cd "$k" && echo 2.0 > debian-binary \
    && tar --owner=0 --group=0 --numeric-owner --sort=name -czf control.tar.gz control md5sums postinst \
    && tar --owner=0 --group=0 --numeric-owner --sort=name -czf data.tar.gz -C "$d" . \
    && ar rc "$deb" debian-binary control.tar.gz data.tar.gz)
done

# tarballs for anything else: the binary, the unit, the example and the docs, no installer
for a in ${TARBALLS:-amd64 arm64 armv7 armv6}; do
  case $a in amd64) ga=amd64; arm= ;; arm64) ga=arm64; arm= ;; armv7) ga=arm; arm=7 ;; armv6) ga=arm; arm=6 ;; *) echo "build-witness-pkgs.sh: unknown tarball arch $a" >&2; exit 2 ;; esac
  n="dmzd-witness-$ver-linux-$a"; t="$work/$n"; mkdir -p "$t"
  gobuild "$ga" "$arm" "$t/dmzd-witness"
  cp packaging/arch/dmzd-witness.service packaging/witness/witness.env.example docs/admin/WITNESS.md LICENSE "$t/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/$n.tar.gz" "$n"
done
ls -l "$out"
