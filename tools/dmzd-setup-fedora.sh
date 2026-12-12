#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Set up the dmzd package repository on a fresh Fedora install (also CentOS Stream and RHEL): import the registry key, write the dnf repository, install.
# Run it ON the box as root (docs/install/INSTALL-OTHER.md is the same procedure by hand). Safe to run again.
#
#   sudo tools/dmzd-setup-fedora.sh                  the release channel (group `dmzd`), installs dmzd-tools
#   sudo tools/dmzd-setup-fedora.sh --testing        the testing channel (group `dmzd-testing`, every push to master)
#   options: --no-install   --package NAME (default dmzd-tools; on Fedora 43 the daemon is `dmzd`, testing channel only, Q-FED-1)
#            --no-gpgcheck (package signatures not checked: only the repository index, as the docs say for unsigned rpms)   --dry-run
#            --server URL (default https://git.ashbyte.com/api/packages/Firewallers/rpm)   --fingerprint FPR (default: the registry key in the docs)
# The key fingerprint is checked before it is imported.
set -euo pipefail

BASE=https://git.ashbyte.com/api/packages/Firewallers/rpm
FPR=B926EB9AD7F790632467930577FF839B0B7E94C2
REPO=dmzd
PKG=dmzd-tools
INSTALL=1
GPGCHECK=0
DRY=0
while [ $# -gt 0 ]; do
	case "$1" in
		--testing) REPO=dmzd-testing ;;
		--no-install) INSTALL=0 ;;
		--package) PKG=${2:?--package needs a name}; shift ;;
		--server) BASE=${2:?--server needs a URL}; shift ;;
		--fingerprint) FPR=${2:?--fingerprint needs a value}; shift ;;
		--gpgcheck) GPGCHECK=1 ;;
		--no-gpgcheck) GPGCHECK=0 ;;
		--dry-run) DRY=1 ;;
		-h | --help) sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "usage: $0 [--testing] [--no-install] [--package NAME] [--server URL] [--fingerprint FPR] [--gpgcheck] [--dry-run]" >&2; exit 2 ;;
	esac
	shift
done
die() { echo "error: $*" >&2; exit 1; }
say() { echo "+ $*"; }
run() { say "$*"; [ "$DRY" = 1 ] || "$@"; }

. "${OS_RELEASE:-/etc/os-release}"
case "${ID:-}:${ID_LIKE:-}" in fedora:* | rhel:* | centos:* | rocky:* | almalinux:* | *:*fedora* | *:*rhel*) ;; *) die "this is not Fedora, CentOS or RHEL (ID=${ID:-?})" ;; esac
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v curl >/dev/null || die "curl is needed (dnf install curl)"
command -v gpg >/dev/null || die "gpg is needed to check the key fingerprint (dnf install gnupg2)"
DIR=${YUM_REPOS_D:-/etc/yum.repos.d}

# 1. the key, with its fingerprint checked first
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
say "curl -fsS $BASE/repository.key"
curl -fsS "$BASE/repository.key" >"$TMP" || die "could not fetch $BASE/repository.key"
GOT=$(gpg --show-keys --with-colons "$TMP" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
[ "$GOT" = "$FPR" ] || die "the registry key has fingerprint '$GOT', expected $FPR: not importing it (--fingerprint overrides, after you checked it)"
run rpm --import "$TMP"

# 2a. the channel must exist: nothing is published to the release channel `dmzd` until the first release is tagged, and pacman/dnf would
# then fail on a section this script wrote (field, 2026-12-11). Checked before the configuration is touched.
if [ "$DRY" != 1 ] && ! curl -fsI -o /dev/null "$BASE/$REPO/repodata/repomd.xml"; then
	echo "error: the channel [$REPO] has nothing published at $BASE/$REPO (no release yet?)." >&2
	[ "$REPO" = dmzd ] && echo "       Use the testing channel: $0 --testing" >&2
	die "the repository configuration was not changed"
fi
# 2. the repository (one file per channel; the other channel's file is left alone but disabled would hide the same package names, so say so)
F="$DIR/$REPO.repo"
BODY=$(printf '[%s]\nname=%s\nbaseurl=%s/%s\nenabled=1\ngpgcheck=%s\nrepo_gpgcheck=1\ngpgkey=%s/repository.key\n' "$REPO" "$REPO" "$BASE" "$REPO" "$GPGCHECK" "$BASE")
if [ -f "$F" ] && [ "$(cat "$F")" = "$BODY" ]; then
	echo "$F is already as wanted"
else
	say "write $F"
	[ "$DRY" = 1 ] || printf '%s\n' "$BODY" >"$F"
fi
OTHER=dmzd-testing; [ "$REPO" = dmzd-testing ] && OTHER=dmzd
[ -f "$DIR/$OTHER.repo" ] && echo "warning: $DIR/$OTHER.repo also exists; both channels carry the same package names, keep one enabled" >&2

# 3. install
run dnf -y makecache --repo "$REPO"
[ "$INSTALL" = 1 ] && run dnf -y install "$PKG"
echo "done: repository [$REPO]$( [ "$INSTALL" = 1 ] && echo ", $PKG installed")."
