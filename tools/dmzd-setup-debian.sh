#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Set up the dmzd package repository on a fresh Debian install (also Ubuntu): fetch the registry key, check its fingerprint, write the apt source, install.
# Run it ON the box as root (docs/install/INSTALL-OTHER.md is the same procedure by hand). Safe to run again.
#
#   sudo tools/dmzd-setup-debian.sh                  the release channel (distribution `dmzd`; empty until the first release: it says so), installs dmzd-tools
#   sudo tools/dmzd-setup-debian.sh --testing        the testing channel (distribution `dmzd-testing`, every push to master)
#   options: --no-install (key and source only)   --package NAME (default dmzd-tools; dmzd-witness for a lease witness)   --dry-run (print, change nothing)
#            --server URL (default https://git.ashbyte.com/api/packages/Firewallers/debian)   --fingerprint FPR (default: the registry key in the docs)
# The key fingerprint is checked before the key is written; the source trusts that key only for this repository (signed-by=).
set -euo pipefail

BASE=https://git.ashbyte.com/api/packages/Firewallers/debian
FPR=706BC5A7659DEFD0DA6DF4DF356ECF7B7C6A8AA4
REPO=dmzd
PKG=dmzd-tools
INSTALL=1
DRY=0
while [ $# -gt 0 ]; do
	case "$1" in
		--testing) REPO=dmzd-testing ;;
		--no-install) INSTALL=0 ;;
		--package) PKG=${2:?--package needs a name}; shift ;;
		--server) BASE=${2:?--server needs a URL}; shift ;;
		--fingerprint) FPR=${2:?--fingerprint needs a value}; shift ;;
		--dry-run) DRY=1 ;;
		-h | --help) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "usage: $0 [--testing] [--no-install] [--package NAME] [--server URL] [--fingerprint FPR] [--dry-run]" >&2; exit 2 ;;
	esac
	shift
done
die() { echo "error: $*" >&2; exit 1; }
say() { echo "+ $*"; }
run() { say "$*"; [ "$DRY" = 1 ] || "$@"; }

. "${OS_RELEASE:-/etc/os-release}"
case "${ID:-}:${ID_LIKE:-}" in debian:* | ubuntu:* | *:*debian*) ;; *) die "this is not Debian or Ubuntu (ID=${ID:-?}); Arch: tools/dmzd-setup-arch.sh, Fedora: tools/dmzd-setup-fedora.sh" ;; esac
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
export DEBIAN_FRONTEND=noninteractive
need=()
command -v curl >/dev/null || need+=(curl)
command -v gpg >/dev/null || need+=(gpg)
[ -f /etc/ssl/certs/ca-certificates.crt ] || need+=(ca-certificates)
if [ "${#need[@]}" -gt 0 ]; then
	run apt-get update -q
	run apt-get install -y -q "${need[@]}"
fi
KEYDIR=${APT_KEYRINGS:-/etc/apt/keyrings}
SRCDIR=${APT_SOURCES_D:-/etc/apt/sources.list.d}
KEY=$KEYDIR/$REPO.gpg

# 1. the key, with its fingerprint checked first; written dearmored for signed-by=
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
say "curl -fsS $BASE/repository.key"
curl -fsS "$BASE/repository.key" >"$TMP/key.asc" || die "could not fetch $BASE/repository.key"
GOT=$(gpg --show-keys --with-colons "$TMP/key.asc" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
[ "$GOT" = "$FPR" ] || die "the registry key has fingerprint '$GOT', expected $FPR: not trusting it (--fingerprint overrides, after you checked it)"
gpg --dearmor <"$TMP/key.asc" >"$TMP/key.gpg"

# 2a. the channel must exist: nothing is published to the release channel `dmzd` until the first release is tagged, and apt-get update
# would then fail on a source this script wrote (as on Arch and Fedora, field 2026-12-11). Checked before the configuration is touched.
if [ "$DRY" != 1 ] && ! curl -fsI -o /dev/null "$BASE/dists/$REPO/Release"; then
	echo "error: the channel $REPO has nothing published at $BASE/dists/$REPO (no release yet?)." >&2
	[ "$REPO" = dmzd ] && echo "       Use the testing channel: $0 --testing" >&2
	[ -f "$SRCDIR/$REPO.list" ] && echo "       $SRCDIR/$REPO.list is from an earlier run and apt-get update fails on it; remove it" >&2
	die "the repository configuration was not changed"
fi

# 2. the key and the source (one file each per channel)
if [ -f "$KEY" ] && cmp -s "$KEY" "$TMP/key.gpg"; then
	echo "$KEY is already in place"
else
	say "install -m 0644 key $KEY"
	[ "$DRY" = 1 ] || { install -d -m 0755 "$KEYDIR" && install -m 0644 "$TMP/key.gpg" "$KEY"; }
fi
F=$SRCDIR/$REPO.list
LINE="deb [signed-by=$KEY] $BASE $REPO main"
if [ -f "$F" ] && [ "$(cat "$F")" = "$LINE" ]; then
	echo "$F is already as wanted"
else
	say "write $F: $LINE"
	[ "$DRY" = 1 ] || printf '%s\n' "$LINE" >"$F"
fi
# one channel at a time: both carry the same package names, and apt takes the higher version, which is the testing build
OTHER=dmzd-testing; [ "$REPO" = dmzd-testing ] && OTHER=dmzd
[ -f "$SRCDIR/$OTHER.list" ] && echo "warning: $SRCDIR/$OTHER.list also exists; both channels carry the same package names, keep one of them" >&2

# 3. refresh and install
run apt-get update -q
[ "$INSTALL" = 1 ] && run apt-get install -y -q "$PKG"
echo "done: repository $REPO$( [ "$INSTALL" = 1 ] && echo ", $PKG installed")."
