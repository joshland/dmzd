#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# fedora-dnf-use-cache.sh: point dnf at the package cache built by arch-pkgcache-setup.sh, which serves Fedora under
# /fedora/ beside Arch. The Fedora counterpart of arch-pacman-use-cache.sh. Run it ON the box, as root. Fedora with dnf5 (41 and later).
#
#   sudo tools/fedora-dnf-use-cache.sh --server http://cache1:3142 [--server http://cache2:3142]
#   sudo tools/fedora-dnf-use-cache.sh --server http://cache1:3142 --cache-only [--keep dmzd-testing]   a box with no internet
#   sudo tools/fedora-dnf-use-cache.sh --remove
#   tools/fedora-dnf-use-cache.sh --server URL --dry-run      show the file, change nothing (no root needed)
#
# How: one file, /etc/dnf/repos.override.d/90-pkgcache.repo (dnf5 reads it over the repository files, which stay untouched; `dnf
# config-manager setopt` writes 99-config_manager.repo, which still wins). For the repositories `fedora` and `updates` it sets baseurl
# to the cache servers and then a public mirror (--fallback, default https://dl.fedoraproject.org/pub/fedora/linux), and empties
# metalink, which would otherwise pick a mirror and bypass the cache. dnf tries the baseurl list in order, so it falls back to the public
# mirror when the cache is down. Other repositories (the dmzd registry, openh264, third-party) are left alone: the cache serves Fedora's
# own tree only, unless --cache-only: then every other enabled repository (fedora-cisco-openh264, updates-testing, third-party) is
# disabled in the same file (enabled=0), except those named with --keep, so a box that reaches only the cache can still run dnf. A
# rerun keeps the repositories it disabled before. openh264 never goes through the cache: Cisco's licence covers only the binary
# Cisco serves. --remove deletes the file, which enables them again. The test (skip with --no-test): dnf makecache, then one small
# package fetched twice through the cache; the second should be a HIT.
set -euo pipefail

DIR=${DNF_OVERRIDE_DIR:-/etc/dnf/repos.override.d}
REPOS_DIR=${DNF_REPOS_DIR:-/etc/yum.repos.d}
CACHE_ONLY=0
KEEP=()
FILE=$DIR/90-pkgcache.repo
FALLBACK=https://dl.fedoraproject.org/pub/fedora/linux
SERVERS=()
ACTION=apply
DRY=0
TEST=1

usage() { sed -n '3,22p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
	--server) SERVERS+=("${2:?--server needs a URL}"); shift 2 ;;
	--fallback) FALLBACK=${2:?--fallback needs a URL (or none)}; shift 2 ;;
	--remove) ACTION=remove; shift ;;
	--cache-only) CACHE_ONLY=1; shift ;;
	--keep) KEEP+=("${2:?--keep needs a repository id}"); shift 2 ;;
	--dry-run) DRY=1; shift ;;
	--no-test) TEST=0; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

if [ "$DRY" != 1 ] && [ -z "${DNF_OVERRIDE_DIR:-}" ]; then
	command -v dnf5 >/dev/null || die "dnf5 not found: this needs Fedora 41 or later (repos.override.d is a dnf5 feature)"
	[ "$(id -u)" = 0 ] || die "run as root (or --dry-run)"
fi

if [ "$ACTION" = remove ]; then
	if [ -f "$FILE" ]; then
		if [ "$DRY" = 1 ]; then echo "would remove $FILE"; else rm -f "$FILE"; echo "removed $FILE; dnf uses its mirrors again"; fi
	else
		echo "nothing to remove: $FILE does not exist"
	fi
	exit 0
fi

[ ${#SERVERS[@]} -gt 0 ] || { usage >&2; die "give --server URL (the cache, e.g. http://cache1:3142)"; }
for i in "${!SERVERS[@]}"; do
	[[ ${SERVERS[$i]} =~ ^https?://[A-Za-z0-9.:-]+/?$ ]] || die "--server is the cache's base URL such as http://cache1:3142, without a path: ${SERVERS[$i]}"
	SERVERS[$i]=${SERVERS[$i]%/}
done
[ "$FALLBACK" = none ] || [[ $FALLBACK =~ ^https?:// ]] || die "--fallback is a URL of a Fedora tree (with releases/ and updates/), or none"
FALLBACK=${FALLBACK%/}

# baseurls PATH: the caches' /fedora/PATH, then the fallback's PATH
baseurls() {
	local out=() s
	for s in "${SERVERS[@]}"; do out+=("$s/fedora/$1"); done
	[ "$FALLBACK" = none ] || out+=("$FALLBACK/$1")
	echo "${out[*]}"
}
BODY="# Written by fedora-dnf-use-cache.sh: the package cache first, then a public mirror. Remove with --remove.
[fedora]
baseurl=$(baseurls 'releases/$releasever/Everything/$basearch/os/')
metalink=

[updates]
baseurl=$(baseurls 'updates/$releasever/Everything/$basearch/')
metalink="

# --cache-only: the other repositories, disabled. Those enabled in the repository files, plus those this file disabled before (so a
# rerun gives the same file), minus fedora, updates and every --keep.
if [ "$CACHE_ONLY" = 1 ]; then
	enabled=$(awk '
		/^[[:space:]]*\[[^]]+\][[:space:]]*$/ { if (id != "" && on) print id; id = $0; gsub(/[][[:space:]]/, "", id); on = 1; next }
		/^[[:space:]]*enabled[[:space:]]*=/ { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); on = (v ~ /^(1|yes|true|on)/) }
		END { if (id != "" && on) print id }' "$REPOS_DIR"/*.repo 2>/dev/null || true)
	before=$([ -f "$FILE" ] && awk '/^\[/ { id = $0; gsub(/[][[:space:]]/, "", id) } /^enabled=0$/ { print id }' "$FILE" || true)
	off=()
	for r in $(printf '%s\n' $enabled $before | sort -u); do
		case " fedora updates ${KEEP[*]} " in *" $r "*) continue ;; esac
		off+=("$r")
	done
	for r in "${off[@]}"; do BODY+="

[$r]
enabled=0"; done
	[ ${#off[@]} -eq 0 ] || echo "disabled (--cache-only): ${off[*]}${KEEP[*]:+; kept: ${KEEP[*]}}"
fi

if [ "$DRY" = 1 ]; then
	echo "--- $FILE"; echo "$BODY"; exit 0
fi
if [ -f "$FILE" ] && [ "$(cat "$FILE")" = "$BODY" ]; then
	echo "$FILE already as wanted"
else
	install -d -m 0755 "$DIR"
	printf '%s\n' "$BODY" >"$FILE"
	echo "wrote $FILE"
fi

[ "$TEST" = 1 ] || exit 0
dnf5 -q makecache --refresh --repo fedora --repo updates || die "dnf makecache failed; undo with: $0 --remove"
# one small package, fetched twice from the first cache: the second answer should come from the cache
url=$(dnf5 -q repoquery --repo fedora --location setup 2>/dev/null | grep -F "${SERVERS[0]}/" | head -1 || true)
[ -n "$url" ] || { warn "could not resolve a test package through ${SERVERS[0]}"; exit 0; }
for try in 1 2; do
	st=$(curl -fsS -o /dev/null -D - --max-time 120 "$url" 2>/dev/null |
		tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache-status"{print $2} tolower($1)=="cache-status" && $2 ~ /^pkgcache/{print $2} tolower($1)=="x-cache" && $2 ~ /from pkgcache/{print $2}' | head -1) ||
		{ warn "$url did not answer (dnf falls back to $FALLBACK)"; break; }
	echo "  fetch $try of ${url##*/}: ${st:-no cache header}"
done
echo "done: dnf now tries the cache first ('dnf upgrade' as usual)"
