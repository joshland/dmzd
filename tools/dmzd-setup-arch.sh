#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Set up the dmzd package repository on a fresh Arch install: trust the registry key, add the repository to /etc/pacman.conf, refresh, and install.
# Run it ON the box as root (docs/install/INSTALL-ARCH.md is the same procedure by hand). Safe to run again.
#
#   sudo tools/dmzd-setup-arch.sh                    the release channel (group `dmzd`; empty until the first release: it says so), installs dmzd-all
#   sudo tools/dmzd-setup-arch.sh --testing          the testing channel (group `dmzd-testing`, every push to master)
#   options: --no-install (repository and key only)   --package NAME (default dmzd-all)   --dry-run (print, change nothing)
#            --server URL (a mirror of the registry; default https://git.ashbyte.com/api/packages/Firewallers/arch)
# The key fingerprint is checked against the one in the docs before it is trusted; the default SigLevel of pacman.conf is kept.
set -euo pipefail

BASE=https://git.ashbyte.com/api/packages/Firewallers/arch
FPR=22D333108EE6BE1EA7A4A4214480564A7CB251A9
REPO=dmzd
PKG=dmzd-all
INSTALL=1
DRY=0
while [ $# -gt 0 ]; do
	case "$1" in
		--testing) REPO=dmzd-testing ;;
		--no-install) INSTALL=0 ;;
		--package) PKG=${2:?--package needs a name}; shift ;;
		--server) BASE=${2:?--server needs a URL}; shift ;;
		--dry-run) DRY=1 ;;
		-h | --help) sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "usage: $0 [--testing] [--no-install] [--package NAME] [--server URL] [--dry-run]" >&2; exit 2 ;;
	esac
	shift
done
die() { echo "error: $*" >&2; exit 1; }
say() { echo "+ $*"; }
run() { say "$*"; [ "$DRY" = 1 ] || "$@"; }

[ -r /etc/arch-release ] || [ "$(. /etc/os-release; echo "${ID:-}")" = arch ] || die "this is not Arch Linux"
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v curl >/dev/null || die "curl is needed (pacman -S curl)"
CONF=${PACMAN_CONF:-/etc/pacman.conf}

# 1. the key, once: the first install cannot use dmzd-keyring (signed by this key)
if pacman-key --list-keys "$FPR" >/dev/null 2>&1 && [ -z "${FORCE_KEY:-}" ]; then
	echo "key $FPR is already in the pacman keyring"
else
	TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
	say "curl -fsS $BASE/repository.key"
	curl -fsS "$BASE/repository.key" >"$TMP" || die "could not fetch $BASE/repository.key"
	GOT=$(gpg --show-keys --with-colons "$TMP" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
	[ "$GOT" = "$FPR" ] || die "the registry key has fingerprint '$GOT', expected $FPR: not trusting it"
	run pacman-key --add "$TMP"
	run pacman-key --lsign-key "$FPR"
fi

# 2a. the channel must exist: nothing is published to the release channel `dmzd` until the first release is tagged, and pacman/dnf would
# then fail on a section this script wrote (field, 2026-12-11). Checked before the configuration is touched.
if [ "$DRY" != 1 ] && ! curl -fsI -o /dev/null "$BASE/$REPO/x86_64/$REPO.db"; then
	echo "error: the channel [$REPO] has nothing published at $BASE/$REPO (no release yet?)." >&2
	[ "$REPO" = dmzd ] && echo "       Use the testing channel: $0 --testing" >&2
	if grep -q "^\[$REPO\]" "$CONF"; then
		echo "       $CONF has [$REPO] from an earlier run and pacman -Sy fails on it; remove it: sed -i '/^\[$REPO\]\$/,/^Server = /d' $CONF" >&2
	fi
	die "the repository configuration was not changed"
fi
# 2. the repository
if grep -q "^\[$REPO\]" "$CONF"; then
	echo "$CONF already has [$REPO]"
else
	say "append [$REPO] to $CONF"
	[ "$DRY" = 1 ] || printf '\n[%s]\nServer = %s/%s/x86_64\n' "$REPO" "$BASE" "$REPO" >>"$CONF"
fi
# one channel at a time: both groups carry the same package names
OTHER=dmzd-testing; [ "$REPO" = dmzd-testing ] && OTHER=dmzd
grep -q "^\[$OTHER\]" "$CONF" && echo "warning: $CONF also has [$OTHER]; pacman uses the first repository that has a package, so keep one of them" >&2

# 3. refresh and install
run pacman -Sy
[ "$INSTALL" = 1 ] && run pacman -S --needed --noconfirm "$PKG"
echo "done: repository [$REPO]$( [ "$INSTALL" = 1 ] && echo ", $PKG installed")."
echo "next, at the console of the box: sudo dmzctl journal on; sudo dmzctl takeover   (docs/install/INSTALL-ARCH.md)"
