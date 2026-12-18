#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# arch-pacman-use-cache.sh: point pacman at a package cache built by
# arch-pkgcache-setup.sh (nginx or squid).
#
# Mirror mode (default)
#   - Writes the cache servers to /etc/pacman.d/pkgcache-mirrorlist and puts an
#     Include for it in front of the existing mirrorlist Include, in each repo
#     section that uses /etc/pacman.d/mirrorlist.
#   - pacman tries the cache first and falls back to your normal mirrors when
#     the cache is down.
#   - reflector and pacman-mirrorlist updates never touch the cache file.
#   - ParallelDownloads keeps working.
#
# Proxy mode (--proxy URL)
#   - For a plain forward proxy (stock squid on 3128): pacman downloads through
#     curl with --proxy (XferCommand).
#   - Use mirror mode for the cache from arch-pkgcache-setup.sh. In proxy mode:
#     - An HTTPS mirror is a CONNECT tunnel, so nothing is cached unless your
#       mirrorlist uses http:// mirrors.
#     - XferCommand turns ParallelDownloads off.
#     - There is no fallback when the proxy is down.
#
# --remove undoes either mode. pacman.conf is backed up before every change and
# restored if pacman-conf rejects the result.
set -euo pipefail

CONF=/etc/pacman.conf
LIST=/etc/pacman.d/pkgcache-mirrorlist
MARK="# pkgcache: the next line was added by arch-pacman-use-cache.sh"
SERVERS=()
PROXY=""
REPOS=""
ACTION=apply
DRY=0
TEST=1

usage() {
	cat <<'EOF'
Usage: arch-pacman-use-cache.sh --server URL [--server URL ...] [options]
       arch-pacman-use-cache.sh --proxy URL [options]
       arch-pacman-use-cache.sh --remove

  --server URL   a cache node. Either the full form
                 'http://cache1:3142/$repo/os/$arch' (single quotes) or a base
                 URL such as http://cache1:3142. Repeat for several nodes, tried
                 in order.
  --proxy URL    forward-proxy mode instead (e.g. http://squid1:3128)
  --repos LIST   comma-separated repo sections (default: every section that
                 includes /etc/pacman.d/mirrorlist)
  --remove       undo the change
  --no-test      skip the fetch test
  --dry-run      show the resulting pacman.conf diff; change nothing
  --conf PATH    pacman.conf to edit (default /etc/pacman.conf)
  --list PATH    cache mirrorlist to write (default /etc/pacman.d/pkgcache-mirrorlist)
EOF
}

die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
	--server) SERVERS+=("${2:?}"); shift 2 ;;
	--proxy) PROXY=${2:?}; shift 2 ;;
	--repos) REPOS=${2:?}; shift 2 ;;
	--remove) ACTION=remove; shift ;;
	--no-test) TEST=0; shift ;;
	--dry-run) DRY=1; shift ;;
	--conf) CONF=${2:?}; shift 2 ;;
	--list) LIST=${2:?}; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

if [ "$ACTION" = apply ]; then
	[ ${#SERVERS[@]} -gt 0 ] || [ -n "$PROXY" ] || { usage >&2; die "give --server or --proxy"; }
	[ ${#SERVERS[@]} -eq 0 ] || [ -z "$PROXY" ] || die "--server and --proxy are separate modes; pick one"
fi
[ -f "$CONF" ] || die "$CONF not found"
[ "$DRY" = 1 ] || [ -w "$CONF" ] || die "$CONF is not writable: run as root (or --dry-run)"

# Normalise each server to the mirrorlist form.
FULL=()
for s in "${SERVERS[@]}"; do
	[[ $s =~ ^https?:// ]] || die "server must start with http:// or https://: $s"
	case "$s" in
	*'$repo'*) FULL+=("$s") ;;
	*) FULL+=("${s%/}/\$repo/os/\$arch") ;;
	esac
done

# Strip everything this script ever added: each marker line and the line
# after it. (pacman has no trailing comments, so the marker is a line of its own.)
strip() { awk -v mark="$MARK" '$0 == mark { skip = 1; next } skip { skip = 0; next } { print }' "$1"; }

# Insert our Include in front of the mirrorlist Include in the chosen sections.
add_include() {
	awk -v list="$LIST" -v mark="$MARK" -v repos=",$REPOS," '
		/^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
			sec = $0; gsub(/[][[:space:]]/, "", sec); done = 0
		}
		/^[[:space:]]*Include[[:space:]]*=[[:space:]]*\/etc\/pacman\.d\/mirrorlist[[:space:]]*$/ {
			if (!done && sec != "options" && (repos == ",," || index(repos, "," sec ","))) {
				print mark; print "Include = " list; done = 1
			}
		}
		{ print }' "$1"
}

# Set XferCommand in [options], after the section header.
add_xfer() {
	local cmd="XferCommand = /usr/bin/curl --proxy $PROXY --fail --location --retry 3 --retry-delay 2 --connect-timeout 15 -C - -o %o %u"
	awk -v cmd="$cmd" -v mark="$MARK" '
		{ print }
		/^[[:space:]]*\[options\][[:space:]]*$/ { print mark; print cmd }' "$1"
}

tmp=$(mktemp)
trap 'rm -f "$tmp" "$tmp.2"' EXIT
strip "$CONF" >"$tmp"
if [ "$ACTION" = apply ]; then
	if [ -n "$PROXY" ]; then
		grep -qE '^[[:space:]]*XferCommand' "$tmp" && die "$CONF already has its own XferCommand; remove it first"
		add_xfer "$tmp" >"$tmp.2"
	else
		add_include "$tmp" >"$tmp.2"
		grep -qF "$MARK" "$tmp.2" || die "no repo section in $CONF includes /etc/pacman.d/mirrorlist${REPOS:+ among: $REPOS}"
	fi
	mv "$tmp.2" "$tmp"
fi

if [ "$DRY" = 1 ]; then
	diff -u "$CONF" "$tmp" || true
	if [ ${#FULL[@]} -gt 0 ]; then
		echo "--- $LIST"
		printf 'Server = %s\n' "${FULL[@]}"
	fi
	exit 0
fi

if cmp -s "$CONF" "$tmp"; then
	echo "$CONF already as wanted"
else
	bak="$CONF.pkgcache-bak.$(date +%Y%m%d%H%M%S)"
	cp -a "$CONF" "$bak"
	cat "$tmp" >"$CONF"
	echo "updated $CONF (backup: $bak)"
fi

if [ "$ACTION" = remove ]; then
	rm -f "$LIST"
	pacman-conf --config "$CONF" >/dev/null || die "pacman-conf rejects $CONF; restore the backup"
	echo "removed the cache settings; pacman uses its normal mirrors again"
	exit 0
fi

if [ ${#FULL[@]} -gt 0 ]; then
	{
		echo "# Written by arch-pacman-use-cache.sh. Tried before /etc/pacman.d/mirrorlist."
		printf 'Server = %s\n' "${FULL[@]}"
	} >"$LIST"
	echo "wrote $LIST"
fi

if ! pacman-conf --config "$CONF" >/dev/null; then
	[ -n "${bak:-}" ] && cp -a "$bak" "$CONF"
	die "pacman-conf rejected the result; $CONF restored"
fi

[ "$TEST" = 1 ] || exit 0
arch=$(pacman-conf --config "$CONF" Architecture | head -1)
[ "$arch" != auto ] && [ -n "$arch" ] || arch=$(uname -m)
if [ -n "$PROXY" ]; then
	echo "test: curl through $PROXY"
	curl -fsS -o /dev/null --max-time 20 --proxy "$PROXY" "http://geo.mirror.pkgbuild.com/core/os/$arch/core.db" &&
		echo "  ok: the proxy reaches a mirror" || warn "the proxy did not fetch core.db"
	exit 0
fi
for s in "${FULL[@]}"; do
	base=${s//\$arch/$arch}
	db=${base//\$repo/core}/core.db
	if curl -fsS -o /dev/null --max-time 20 "$db"; then
		echo "ok: $db"
	else
		warn "cache not answering: $db (pacman will fall back to the normal mirrors)"
		continue
	fi
	# Fetch one small package twice: the second answer should come from the cache.
	pkgurl=$(pacman -Sp --config "$CONF" pacman 2>/dev/null | head -1 || true)
	file=${pkgurl##*/}
	[ -n "$file" ] || { warn "could not resolve a test package (run pacman -Sy first)"; continue; }
	url=${base//\$repo/core}/$file
	for try in 1 2; do
		st=$(curl -fsS -o /dev/null -D - --max-time 120 "$url" |
			tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache-status"{print $2} tolower($1)=="cache-status" && $2 ~ /^pkgcache/{print $2} tolower($1)=="x-cache" && $2 ~ /from pkgcache/{print $2}' | head -1)
		echo "  fetch $try of $file: ${st:-no cache header}"
	done
done
echo "done: pacman now tries the cache first ('pacman -Syu' as usual)"
