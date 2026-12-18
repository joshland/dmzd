#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# debian-apt-use-cache.sh: point apt at the package cache built by arch-pkgcache-setup.sh (nginx or squid), which serves Debian under
# /debian/ and /debian-security/ beside Arch. The Debian counterpart of arch-pacman-use-cache.sh. Run it ON the box, as root.
#
#   sudo tools/debian-apt-use-cache.sh --server http://cache1:3142 [--server http://cache2:3142]
#   sudo tools/debian-apt-use-cache.sh --remove
#   tools/debian-apt-use-cache.sh --server URL --dry-run      show the change, change nothing (no root needed)
#
# How (apt's mirror method, apt 1.6 and later):
#   - Every Debian source (a URI whose whole path is /debian or /debian-security, in sources.list, sources.list.d/*.list and *.sources) becomes
#     mirror+file:/etc/apt/pkgcache/debian.list (or debian-security.list). Each of those files lists the cache servers first and the
#     source's own URI after them, so apt tries the cache first and falls back to your normal mirror when the cache is down.
#   - The original of each changed file is kept beside it as <file>.pkgcache-orig; a second run starts again from it, so running twice
#     changes nothing, and --remove puts the originals back (an edit made to the changed file in between is lost: edit the .pkgcache-orig).
#   - A source that already uses the mirror method (Debian's cloud images: mirror+file:///etc/apt/mirrors/debian.list) is handled the same
#     way: it points at the cache list, and the URIs of its own list become the fallbacks; that list file itself is not changed.
#   - Other sources (the dmzd registry, Ubuntu, third-party) are left alone: the cache serves Debian only.
#   - The test (skip with --no-test): apt-get update, then one small package fetched twice through the cache; the second should be a HIT.
set -euo pipefail

ETC=${APT_ETC:-/etc/apt}
SERVERS=()
ACTION=apply
DRY=0
TEST=1

usage() { sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
	--server) SERVERS+=("${2:?--server needs a URL}"); shift 2 ;;
	--remove) ACTION=remove; shift ;;
	--dry-run) DRY=1; shift ;;
	--no-test) TEST=0; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

LISTDIR=$ETC/pkgcache
[ -d "$ETC" ] || die "$ETC not found: is this Debian?"
if [ "$ACTION" = apply ]; then
	[ ${#SERVERS[@]} -gt 0 ] || { usage >&2; die "give --server URL (the cache, e.g. http://cache1:3142)"; }
	for i in "${!SERVERS[@]}"; do
		[[ ${SERVERS[$i]} =~ ^https?://[A-Za-z0-9.:-]+/?$ ]] || die "--server is the cache's base URL such as http://cache1:3142, without a path: ${SERVERS[$i]}"
		SERVERS[$i]=${SERVERS[$i]%/}
	done
fi
[ "$DRY" = 1 ] || [ -w "$ETC" ] || die "$ETC is not writable: run as root (or --dry-run)"

files=()
for f in "$ETC/sources.list" "$ETC"/sources.list.d/*.list "$ETC"/sources.list.d/*.sources; do
	[ -f "$f" ] && files+=("$f")
done

# --remove: put the originals back
if [ "$ACTION" = remove ]; then
	n=0
	for f in "${files[@]}"; do
		[ -f "$f.pkgcache-orig" ] || continue
		n=$((n + 1))
		if [ "$DRY" = 1 ]; then diff -u "$f" "$f.pkgcache-orig" || true; else mv "$f.pkgcache-orig" "$f"; echo "restored $f"; fi
	done
	[ "$DRY" = 1 ] || rm -rf "$LISTDIR"
	[ "$n" -gt 0 ] || echo "nothing to remove: no source was changed by this script"
	[ "$DRY" = 1 ] || [ "$n" = 0 ] || ! command -v apt-get >/dev/null || apt-get update -q
	exit 0
fi

# the Debian URIs of a file: http(s)://host/debian or http(s)://host/debian-security (the whole path: the dmzd registry's
# .../api/packages/<owner>/debian is not one), on deb/deb-src lines and URIs: lines
uris_of() { grep -E '^[[:space:]]*(deb|deb-src|URIs:)[[:space:]]' "$1" | grep -oE 'https?://[^/[:space:]]+/debian(-security)?/?([[:space:]]|$)' | sed -E 's/[[:space:]]+$//; s|/$||' || true; }
# A source that already uses apt's mirror method (Debian's cloud images: URIs: mirror+file:///etc/apt/mirrors/debian.list) names a list
# file; when that list holds Debian URIs, the source goes through the cache list of its kind and the list's URIs become the fallbacks.
# mirror_lists_of FILE: the list paths its deb/deb-src/URIs: lines name (not ours)
mirror_lists_of() {
	grep -E '^[[:space:]]*(deb|deb-src|URIs:)[[:space:]]' "$1" | grep -oE 'mirror\+file:(//)?/[^[:space:]]+' | sed -E 's#^mirror\+file:(//)?##' |
		grep -v "^$LISTDIR/" || true
}
# list_uris PATH: the Debian URIs of a mirror list (the first field of each line that is not a comment)
list_uris() { [ -r "$1" ] && awk '!/^[[:space:]]*(#|$)/ { print $1 }' "$1" | grep -E '^https?://[^/]+/debian(-security)?/?$' | sed 's|/$||' || true; }
declare -A list_kind=()   # a mirror list path -> debian or debian-security
# the file with each Debian URI, and each Debian mirror list, replaced by the cache list of its kind
rewrite() {
	local extra="" path esc
	for path in "${!list_kind[@]}"; do
		esc=$(printf '%s' "$path" | sed -E 's/[].[*^$+?(){}|\\]/\\&/g')
		extra+="s#mirror\\+file:(//)?$esc([[:space:]]|\$)#mirror+file:$LISTDIR/${list_kind[$path]}.list\\2#g
"
	done
	sed -E "/^[[:space:]]*(deb|deb-src|URIs:)[[:space:]]/{
		s#https?://[^/[:space:]]+/debian-security/?([[:space:]]|\$)#mirror+file:$LISTDIR/debian-security.list\\1#g
		s#https?://[^/[:space:]]+/debian/?([[:space:]]|\$)#mirror+file:$LISTDIR/debian.list\\1#g
		$extra}" "$1"
}

declare -A orig_uris=([debian]="" [debian-security]="")
changed=()
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in "${files[@]}"; do
	src=$f; [ -f "$f.pkgcache-orig" ] && src=$f.pkgcache-orig
	for path in $(mirror_lists_of "$src"); do
		lu=$(list_uris "$path")
		[ -n "$lu" ] || continue
		case "$lu" in *-security*) list_kind[$path]=debian-security ;; *) list_kind[$path]=debian ;; esac
		for u in $lu; do
			k=${list_kind[$path]}
			case " ${orig_uris[$k]} " in *" $u "*) ;; *) orig_uris[$k]="${orig_uris[$k]:+${orig_uris[$k]} }$u" ;; esac
		done
	done
	for u in $(uris_of "$src"); do
		case "$u" in */debian-security) k=debian-security ;; *) k=debian ;; esac
		case " ${orig_uris[$k]} " in *" $u "*) ;; *) orig_uris[$k]="${orig_uris[$k]:+${orig_uris[$k]} }$u" ;; esac
	done
	rewrite "$src" >"$tmp/$(basename "$f")"
	cmp -s "$src" "$tmp/$(basename "$f")" || changed+=("$f")
done
[ ${#changed[@]} -gt 0 ] || die "no Debian source (a URI whose path is /debian or /debian-security) in $ETC/sources.list or $ETC/sources.list.d/"

# the mirror lists: the caches first, then the URIs the sources had (apt tries them in order)
for k in debian debian-security; do
	[ -n "${orig_uris[$k]}" ] || continue
	{
		echo "# Written by debian-apt-use-cache.sh: the package cache first, then the normal mirror. Remove with --remove."
		# priority (lower first): apt shuffles the entries of one priority, so the caches and the fallbacks keep their order this way
		p=1; for s in "${SERVERS[@]}"; do printf '%s\tpriority:%d\n' "$s/$k" "$p"; p=$((p + 1)); done
		for u in ${orig_uris[$k]}; do printf '%s\tpriority:90\n' "$u"; done
	} >"$tmp/$k.list"
done

if [ "$DRY" = 1 ]; then
	for f in "${changed[@]}"; do
		src=$f; [ -f "$f.pkgcache-orig" ] && src=$f.pkgcache-orig
		diff -u "$src" "$tmp/$(basename "$f")" || true
	done
	for k in debian debian-security; do [ -f "$tmp/$k.list" ] && { echo "--- $LISTDIR/$k.list"; cat "$tmp/$k.list"; }; done
	exit 0
fi

install -d -m 0755 "$LISTDIR"
for k in debian debian-security; do [ -f "$tmp/$k.list" ] && install -m 0644 "$tmp/$k.list" "$LISTDIR/$k.list"; done
for f in "${changed[@]}"; do
	[ -f "$f.pkgcache-orig" ] || cp -a "$f" "$f.pkgcache-orig"
	if cmp -s "$f" "$tmp/$(basename "$f")"; then
		echo "$f already as wanted"
	else
		cat "$tmp/$(basename "$f")" >"$f"
		echo "updated $f (original: $f.pkgcache-orig)"
	fi
done

[ "$TEST" = 1 ] || exit 0
apt-get update -q || die "apt-get update failed; undo with: $0 --remove"
# one small package, fetched twice from the first cache: the second answer should come from the cache
file=$(apt-cache show base-files 2>/dev/null | sed -n 's/^Filename: //p' | head -1)
[ -n "$file" ] || { warn "could not find base-files in the package lists"; exit 0; }
for s in "${SERVERS[@]}"; do
	url=$s/debian/$file
	for try in 1 2; do
		st=$(curl -fsS -o /dev/null -D - --max-time 120 "$url" 2>/dev/null |
			tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache-status"{print $2} tolower($1)=="cache-status" && $2 ~ /^pkgcache/{print $2} tolower($1)=="x-cache" && $2 ~ /from pkgcache/{print $2}' | head -1) ||
			{ warn "$url did not answer (apt falls back to the normal mirror)"; break; }
		echo "  fetch $try of ${file##*/} from $s: ${st:-no cache header}"
	done
done
echo "done: apt now tries the cache first ('apt-get update && apt-get upgrade' as usual)"
