#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# arch-pkgcache-setup.sh: turn an Arch Linux box into a caching mirror for Arch, Debian and Fedora packages (nginx), with the cache on a
# filestore you mount. Run it as often as you like: a rerun with the same options changes nothing and leaves the service alone.
#
#   arch-pkgcache-setup.sh --cache-dir /srv/pkgcache --plan      what it would do, and what the filestore still needs; changes nothing
#   arch-pkgcache-setup.sh --cache-dir /srv/pkgcache             install or update (root)
#   arch-pkgcache-setup.sh --check [--server http://cache1:3142] fetch through the cache, one line per distribution; changes nothing
#
# What it serves, on one port:
#   /$repo/os/$arch/...              Arch;   clients: arch-pacman-use-cache.sh --server http://<cache>:<port>
#   /debian/ and /debian-security/   Debian; clients: debian-apt-use-cache.sh --server http://<cache>:<port>
#   /fedora/                         Fedora; clients: fedora-dnf-use-cache.sh --server http://<cache>:<port>
#
# Mirrors: 1 to 3 per distribution, tried in order. A 404, a 5xx or a dead mirror falls through to the next, so one bad mirror never takes
# a distribution down (2026-12-26: a single Fedora default the cache host could not reach answered every /fedora/ request with a 502).
# Defaults:
#   arch    geo, fastly and london.mirror.pkgbuild.com
#   debian  deb.debian.org (Fastly), cdn-aws.deb.debian.org (CloudFront); both serve /debian/ and /debian-security/ at their root
#   fedora  dl.fedoraproject.org, mirrors.kernel.org, mirror.math.princeton.edu
#
# What is cached: package files (*.pkg.tar.* and their .sig, *.deb, *.rpm) and the index files named by their checksum (Debian's
# by-hash/, Fedora's repodata/<hash>-*), which never change under one name. Repo databases (*.db, Release, InRelease, Packages,
# repomd.xml) always come fresh from a mirror, so a client never sees a stale package list. Every answer carries X-Cache-Status (HIT,
# MISS) and X-Pkgcache-Mirror (the mirror whose turn it was).
#
# Files (one per distribution, so a distribution is added or removed without touching the others):
#   /etc/pkgcache/nginx.conf             the cache, the server and the shared settings
#   /etc/pkgcache/http.d/<dist>.conf     the distribution's upstreams (and Fedora's path map)
#   /etc/pkgcache/server.d/<dist>.conf   the distribution's locations: cached files, then everything else, each a fallback chain
#   /etc/systemd/system/pkgcache.service
# A file is written only when its content changes, a distribution left out (--no-debian, --no-fedora) loses its files, and the new
# configuration is tested (nginx -t) before any live file is replaced. The service is restarted only when its unit changed or it was
# down, reloaded only when the configuration changed, and otherwise not touched. The install ends with --check and fails if any
# distribution it serves does not answer.
#
# The filestore, enforced:
#   - --cache-dir sits on a filesystem you mount for the cache; the root filesystem is refused unless --allow-rootfs.
#   - The cache and the in-flight temp files live in <cache-dir>/nginx/ on that one filesystem: nothing spills onto / when the mount
#     is missing, and pkgcache.service refuses to start without it (RequiresMountsFor= and a mountpoint check).
#   - The cache's size is a share of that filesystem (--fs-percent, default 80), and nginx keeps --min-free-percent free.
#   - A file not requested for --max-age-days is deleted; a cached file older than that is fetched again before it is served.
#
# squid was removed (2026-12-26): nginx falls through to the next mirror on a 404, rewrites a mirror's path, and deletes by age.
set -euo pipefail

CACHE_DIR=""
PORT=3142
LISTEN=""
MAX_AGE_DAYS=14
FS_PCT=80
MIN_FREE_PCT=5
MIRRORS=()
DEB_MIRRORS=()
FED_MIRRORS=()
WITH_DEBIAN=1
WITH_FEDORA=1
ALLOW=()
ACTION=install
ALLOW_ROOTFS=0
CHECK_SERVER=""

CONF_DIR=${PKGCACHE_CONF_DIR:-/etc/pkgcache}
UNIT=${PKGCACHE_UNIT:-/etc/systemd/system/pkgcache.service}

usage() {
	cat <<'EOF'
Usage: arch-pkgcache-setup.sh --cache-dir PATH [options]     install or update (root)
       arch-pkgcache-setup.sh --check [--server URL]          check a running cache

  --cache-dir PATH        filestore mountpoint (or a directory on it) for the cache
  --port N                listen port (default 3142)
  --listen ADDR           listen address (default all addresses)
  --mirror URL            Arch upstream; repeat for fallbacks, in order. Base URL or mirrorlist
                          form, e.g. https://geo.mirror.pkgbuild.com/$repo/os/$arch
                          (default: geo, fastly, then london.mirror.pkgbuild.com)
  --debian-mirror URL     Debian upstream; repeat for fallbacks. A host that serves /debian/ and
                          /debian-security/ at its root (default deb.debian.org, then
                          cdn-aws.deb.debian.org)
  --fedora-mirror URL     Fedora upstream; repeat for fallbacks. The URL of the tree that holds
                          releases/ and updates/ (default dl.fedoraproject.org/pub/fedora/linux,
                          mirrors.kernel.org/fedora, mirror.math.princeton.edu/pub/fedora/linux)
                          Each distribution takes 1 to 3 mirrors.
  --no-debian, --no-fedora  leave a distribution out (its files are removed on the next run)
  --allow CIDR            client network allowed; repeat (default: any; the firewall decides)
  --max-age-days N        cache lifetime in days (default 14)
  --fs-percent N          cache size as a share of the filestore (default 80)
  --min-free-percent N    evict to keep this much of the filesystem free (default 5)
  --allow-rootfs          allow a cache directory on the root filesystem
  --plan                  check the filestore and print the plan; change nothing
  --print-config          print the generated files; change nothing
  --config-only           write the configuration files only (no package, no service)
  --check                 fetch one file per distribution through the cache and print the result;
                          change nothing. Local by default (the distributions configured here);
                          --server URL checks another cache (every distribution not left out)
  -h, --help
EOF
}

die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }
note() { echo "  $*"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--cache-dir) CACHE_DIR=${2:?}; shift 2 ;;
	--backend)
		[ "${2:-}" = nginx ] || die "--backend: squid was removed (2026-12-26); nginx is the only backend, so leave --backend out"
		shift 2 ;;
	--max-object-mb) warn "--max-object-mb was a squid setting and is ignored"; shift 2 ;;
	--port) PORT=${2:?}; shift 2 ;;
	--listen) LISTEN=${2:?}; shift 2 ;;
	--mirror) MIRRORS+=("${2:?}"); shift 2 ;;
	--debian-mirror) DEB_MIRRORS+=("${2:?}"); shift 2 ;;
	--fedora-mirror) FED_MIRRORS+=("${2:?}"); shift 2 ;;
	--no-debian) WITH_DEBIAN=0; shift ;;
	--no-fedora) WITH_FEDORA=0; shift ;;
	--allow) ALLOW+=("${2:?}"); shift 2 ;;
	--max-age-days) MAX_AGE_DAYS=${2:?}; shift 2 ;;
	--fs-percent) FS_PCT=${2:?}; shift 2 ;;
	--min-free-percent) MIN_FREE_PCT=${2:?}; shift 2 ;;
	--allow-rootfs) ALLOW_ROOTFS=1; shift ;;
	--plan) ACTION=plan; shift ;;
	--print-config) ACTION=print; shift ;;
	--config-only) ACTION=config; shift ;;
	--check) ACTION=check; shift ;;
	--server) CHECK_SERVER=${2:?}; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

for v in PORT MAX_AGE_DAYS FS_PCT MIN_FREE_PCT; do
	[[ ${!v} =~ ^[0-9]+$ ]] || die "$v must be a whole number"
done
[ -z "$CHECK_SERVER" ] || [ "$ACTION" = check ] || die "--server goes with --check"

# ---- --check: one fetch per distribution through a running cache ------------
# the path fetched for each distribution: a repo database, so the answer comes from a mirror and proves the chain works end to end
check_path() {
	case $1 in
	arch) echo "/core/os/x86_64/core.db" ;;
	debian) echo "/debian/dists/stable/Release" ;;
	debian-security) echo "/debian-security/dists/stable-security/Release" ;;
	fedora) echo "/fedora/releases/" ;;
	esac
}
run_check() {
	local base=$1 d code t mirror hdr fails=0
	shift
	hdr=$(mktemp)
	for d in "$@"; do
		# once more after a pause: a mirror's first answer can fail on a box whose IPv6 address has no route (the bed's guests, 2026-12-15)
		for try in 1 2; do
			: >"$hdr"
			read -r code t < <(curl -s -o /dev/null -D "$hdr" -w '%{http_code} %{time_total}\n' --max-time 30 "$base$(check_path "$d")" || true)
			code=${code:-000} t=${t:-0}
			[ "$code" = 200 ] && break
			[ "$try" = 2 ] || sleep 3
		done
		mirror=$(tr -d '\r' <"$hdr" | awk -F': ' 'tolower($1)=="x-pkgcache-mirror"{print $2}')
		t=$(printf '%.2f' "$t")
		if [ "$code" = 200 ]; then
			printf '  %-16s ok    HTTP %s  %ss  mirror %s\n' "$d" "$code" "$t" "${mirror:-?}"
		elif [ "$code" = 000 ]; then
			printf '  %-16s FAIL  the cache did not answer (%s)\n' "$d" "$base"
			NO_ANSWER=1 fails=$((fails + 1))
		else
			printf '  %-16s FAIL  HTTP %s  %ss  %s\n' "$d" "$code" "$t" "${mirror:+last mirror tried: $mirror}"
			MIRROR_FAIL=1 fails=$((fails + 1))
		fi
	done
	rm -f "$hdr"
	return "$fails"
}
NO_ANSWER=0 MIRROR_FAIL=0
check_hint() {
	if [ "$NO_ANSWER" = 1 ]; then
		echo "  The cache itself did not answer: is pkgcache.service running (systemctl status pkgcache), and is the port open to you?" >&2
	fi
	[ "$MIRROR_FAIL" = 1 ] || return 0
	cat >&2 <<EOF
  Every mirror of a FAIL line failed from the cache host. The reason is in its journal:
    journalctl -u pkgcache --since -10min | grep -iE 'upstream|SSL|resolv'
  (a TLS verify error, no route, or DNS). Rerun the setup with other mirrors (--mirror, --debian-mirror, --fedora-mirror),
  or leave the distribution out (--no-debian, --no-fedora); the other distributions keep working.
EOF
}

if [ "$ACTION" = check ]; then
	dists=()
	if [ -n "$CHECK_SERVER" ]; then
		[[ $CHECK_SERVER =~ ^https?://[A-Za-z0-9.:-]+/?$ ]] || die "--server is the cache's base URL such as http://cache1:3142, without a path"
		base=${CHECK_SERVER%/}
		dists=(arch)
		[ "$WITH_DEBIAN" = 0 ] || dists+=(debian debian-security)
		[ "$WITH_FEDORA" = 0 ] || dists+=(fedora)
	else
		[ -f "$CONF_DIR/nginx.conf" ] || die "no cache is configured here ($CONF_DIR/nginx.conf); check another one with --server URL"
		port=$(sed -nE 's/^[[:space:]]*listen[[:space:]]+([^;]*:)?([0-9]+);.*/\2/p' "$CONF_DIR/nginx.conf" | head -1)
		base=http://127.0.0.1:${port:-$PORT}
		for d in arch debian fedora; do
			[ -f "$CONF_DIR/server.d/$d.conf" ] || continue
			if [ "$d" = debian ]; then dists+=(debian debian-security); else dists+=("$d"); fi
		done
		echo "service   $(systemctl is-active pkgcache.service 2>/dev/null || true)"
		data=$(sed -nE 's/^[[:space:]]*proxy_cache_path[[:space:]]+([^[:space:]]+).*/\1/p' "$CONF_DIR/nginx.conf" | head -1)
		[ -z "$data" ] || [ ! -d "$data" ] || echo "cache     $(du -sh "$data" 2>/dev/null | cut -f1) in $data"
	fi
	echo "fetching through $base:"
	if run_check "$base" "${dists[@]}"; then exit 0; fi
	check_hint
	exit 1
fi

# ---- everything else needs the cache directory ------------------------------
[ -n "$CACHE_DIR" ] || { usage >&2; die "--cache-dir is required"; }
[ "$FS_PCT" -ge 10 ] && [ "$FS_PCT" -le 95 ] || die "--fs-percent must be 10..95"
[ $((FS_PCT + MIN_FREE_PCT)) -le 100 ] || die "--fs-percent plus --min-free-percent exceeds 100"
[ "$MAX_AGE_DAYS" -ge 1 ] || die "--max-age-days must be at least 1"
# 1 to 3 mirrors for each distribution: the first that answers serves, the others are its fallbacks
[ ${#MIRRORS[@]} -le 3 ] || die "at most 3 --mirror (Arch) are allowed: ${#MIRRORS[@]} given"
[ ${#DEB_MIRRORS[@]} -le 3 ] || die "at most 3 --debian-mirror are allowed: ${#DEB_MIRRORS[@]} given"
[ ${#FED_MIRRORS[@]} -le 3 ] || die "at most 3 --fedora-mirror are allowed: ${#FED_MIRRORS[@]} given"
[ ${#MIRRORS[@]} -gt 0 ] || MIRRORS=(https://geo.mirror.pkgbuild.com https://fastly.mirror.pkgbuild.com https://london.mirror.pkgbuild.com)
[ ${#DEB_MIRRORS[@]} -gt 0 ] || DEB_MIRRORS=(https://deb.debian.org https://cdn-aws.deb.debian.org)
[ ${#FED_MIRRORS[@]} -gt 0 ] || FED_MIRRORS=(https://dl.fedoraproject.org/pub/fedora/linux https://mirrors.kernel.org/fedora https://mirror.math.princeton.edu/pub/fedora/linux)
[ "$WITH_DEBIAN" = 1 ] || DEB_MIRRORS=()
[ "$WITH_FEDORA" = 1 ] || FED_MIRRORS=()

case "$CACHE_DIR" in /*) ;; *) die "--cache-dir must be an absolute path" ;; esac
CACHE_DIR=${CACHE_DIR%/}
[ -n "$CACHE_DIR" ] || die "--cache-dir cannot be /"

# ---- mirrors: scheme, host, port, path prefix -------------------------------
# A_* Arch, D_* Debian, F_* Fedora. An Arch mirror's path is the prefix of $repo/os/$arch; a Debian mirror is a bare host (its /debian/
# is the client's); a Fedora mirror's path replaces the client's /fedora.
A_SCHEME=() A_HOST=() A_PORT=() A_PREFIX=() D_SCHEME=() D_HOST=() D_PORT=() D_PREFIX=() F_SCHEME=() F_HOST=() F_PORT=() F_PREFIX=()
for m in "${MIRRORS[@]}"; do
	u=${m%%\$repo*}
	u=${u%/}
	[[ $u =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?(/.*)?$ ]] || die "cannot parse --mirror: $m"
	p=${BASH_REMATCH[4]}; [ -n "$p" ] || { [ "${BASH_REMATCH[1]}" = https ] && p=443 || p=80; }
	pre=${BASH_REMATCH[5]:-}
	A_SCHEME+=("${BASH_REMATCH[1]}") A_HOST+=("${BASH_REMATCH[2]}") A_PORT+=("$p") A_PREFIX+=("${pre%/}")
done
for m in "${DEB_MIRRORS[@]}"; do
	[[ ${m%/} =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?$ ]] || die "--debian-mirror is a bare host URL such as https://deb.debian.org (it must serve /debian/ at its root): $m"
	p=${BASH_REMATCH[4]}; [ -n "$p" ] || { [ "${BASH_REMATCH[1]}" = https ] && p=443 || p=80; }
	D_SCHEME+=("${BASH_REMATCH[1]}") D_HOST+=("${BASH_REMATCH[2]}") D_PORT+=("$p") D_PREFIX+=("")
done
for m in "${FED_MIRRORS[@]}"; do
	[[ ${m%/} =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?(/.*)?$ ]] || die "cannot parse --fedora-mirror: $m"
	p=${BASH_REMATCH[4]}; [ -n "$p" ] || { [ "${BASH_REMATCH[1]}" = https ] && p=443 || p=80; }
	pre=${BASH_REMATCH[5]:-}
	F_SCHEME+=("${BASH_REMATCH[1]}") F_HOST+=("${BASH_REMATCH[2]}") F_PORT+=("$p") F_PREFIX+=("${pre%/}")
done

# ---- the filestore ----------------------------------------------------------
existing=$CACHE_DIR
while [ ! -e "$existing" ]; do existing=$(dirname "$existing"); done
read -r MOUNT FSTYPE SOURCE < <(findmnt -n -o TARGET,FSTYPE,SOURCE --target "$existing")
read -r FS_SIZE FS_AVAIL < <(findmnt -n -b -o SIZE,AVAIL --target "$existing")
DATA=$CACHE_DIR/nginx

mib() { echo $(($1 / 1048576)); }
human() { numfmt --to=iec-i --suffix=B "$1"; }

existing_cache=0
[ -d "$DATA" ] && existing_cache=$(du -sb "$DATA" 2>/dev/null | cut -f1)
CACHE_BYTES=$((FS_SIZE / 100 * FS_PCT))
MIN_FREE_BYTES=$((FS_SIZE / 100 * MIN_FREE_PCT))
room=$((FS_AVAIL + existing_cache))

problems=()
[ "$MOUNT" != / ] || [ "$ALLOW_ROOTFS" = 1 ] || problems+=("$CACHE_DIR is on the root filesystem. Mount the filestore there first (see below), or pass --allow-rootfs.")
case "$FSTYPE" in
tmpfs | ramfs) problems+=("$MOUNT is $FSTYPE: the cache would live in RAM and vanish at reboot.") ;;
nfs | nfs4 | cifs | smb3 | fuse.*) warn "$MOUNT is $FSTYPE. A network filesystem works but is slow; prefer a local block device (iSCSI or a virtual disk) formatted xfs or ext4." ;;
overlay) problems+=("$MOUNT is an overlay filesystem; use a real one.") ;;
esac
if [ "$CACHE_BYTES" -gt "$room" ] && [ "$ACTION" != print ]; then
	warn "the cache may grow to $(human "$CACHE_BYTES") ($FS_PCT% of $MOUNT), but only $(human "$room") is free there now. Other data shares this filesystem; min_free keeps $(human "$MIN_FREE_BYTES") free regardless."
fi

DISTS=(arch)
[ ${#D_HOST[@]} -eq 0 ] || DISTS+=(debian)
[ ${#F_HOST[@]} -eq 0 ] || DISTS+=(fedora)

plan() {
	echo "== filestore"
	note "cache dir        $CACHE_DIR"
	note "filesystem       $MOUNT ($FSTYPE on $SOURCE)"
	note "size / free      $(human "$FS_SIZE") / $(human "$FS_AVAIL")"
	note "cache budget     $(human "$CACHE_BYTES") ($FS_PCT%), keep $(human "$MIN_FREE_BYTES") free ($MIN_FREE_PCT%)"
	note "max age          $MAX_AGE_DAYS days"
	echo "== layout (all on $MOUNT)"
	note "$DATA/cache   cached packages        (owner http:http, 0750)"
	note "$DATA/tmp     downloads in flight   (owner http:http, 0750)"
	echo "== service"
	note "pkgcache.service: nginx on ${LISTEN:-*}:$PORT, configuration in $CONF_DIR/ (nginx.conf, http.d/, server.d/)"
	[ "$MOUNT" = / ] || note "starts only when $MOUNT is mounted"
	echo "== upstream mirrors, in order"
	for i in "${!A_HOST[@]}"; do note "arch    ${A_SCHEME[$i]}://${A_HOST[$i]}:${A_PORT[$i]}${A_PREFIX[$i]}/"; done
	for i in "${!D_HOST[@]}"; do note "debian  ${D_SCHEME[$i]}://${D_HOST[$i]}:${D_PORT[$i]}/debian/ and /debian-security/"; done
	for i in "${!F_HOST[@]}"; do note "fedora  ${F_SCHEME[$i]}://${F_HOST[$i]}:${F_PORT[$i]}${F_PREFIX[$i]}/ (as /fedora/)"; done
	echo "== clients"
	note "arch-pacman-use-cache.sh --server http://<this-host>:$PORT"
	[ ${#D_HOST[@]} -eq 0 ] || note "debian-apt-use-cache.sh --server http://<this-host>:$PORT"
	[ ${#F_HOST[@]} -eq 0 ] || note "fedora-dnf-use-cache.sh --server http://<this-host>:$PORT"
	if [ "$MOUNT" = / ] && [ "$ALLOW_ROOTFS" != 1 ]; then
		cat <<EOF
== preparing the filestore (needed before install)
  Format and mount a dedicated device on $CACHE_DIR. For example, a virtual
  disk /dev/sdb:
    mkfs.xfs -L pkgcache /dev/sdb          # or: mkfs.ext4 -L pkgcache -m 0 /dev/sdb
    mkdir -p $CACHE_DIR
    echo 'LABEL=pkgcache $CACHE_DIR xfs defaults,noatime,nofail 0 2' >> /etc/fstab
    systemctl daemon-reload && mount $CACHE_DIR
  Notes:
    - nofail lets the box boot without the disk; pkgcache.service then stays
      down instead of filling /.
    - noatime is safe: nginx does not use atime for eviction.
    - NFS: use 'nfs defaults,_netdev,nofail'.
EOF
	fi
	if [ ${#problems[@]} -gt 0 ]; then
		echo "== must be fixed before install"
		for p in "${problems[@]}"; do note "- $p"; done
	fi
}

# ---- config generation ------------------------------------------------------
PKG_RE='\.pkg\.tar\.(zst|xz|gz|bz2)(\.sig)?$'
# Debian and Fedora: the packages, and the index files named by their checksum (they never change under one name)
DEB_RE='^/debian(-security)?/.*(\.u?deb$|/by-hash/)'
RPM_RE='^/fedora/.*(\.rpm$|/repodata/[0-9a-f]{32,}-)'

# gen_chain NAME FIRST-LOCATION cache|raw UPSTREAM P URI: one location per mirror of a distribution (P is the A, D or F arrays), the
# first matched by FIRST-LOCATION and each later one a named fallback (@NAME1, @NAME2) on a 404, a 5xx or a dead mirror.
gen_chain() {
	local name=$1 first=$2 kind=$3 up=$4 uri=$6 i loc next n
	local -n hosts=${5}_HOST schemes=${5}_SCHEME prefixes=${5}_PREFIX
	n=${#hosts[@]}
	for i in "${!hosts[@]}"; do
		if [ "$i" -gt 0 ]; then loc="@$name$i"
		elif [ "$first" = / ]; then loc=/
		else loc="~ \"${first#\~ }\""   # quoted: nginx needs it for a regex with { or }
		fi
		next=""; [ $((i + 1)) -lt "$n" ] && next="error_page 404 410 500 502 503 504 = @$name$((i + 1));"
		echo "location $loc {"
		echo "    set \$pkgcache_mirror ${hosts[$i]};"
		if [ "$kind" = cache ]; then
			cat <<EOF
    proxy_cache pkgcache;
    proxy_cache_key \$uri;
    proxy_cache_valid 200 ${MAX_AGE_DAYS}d;
    proxy_cache_lock on;
    proxy_cache_lock_age 10m;
    proxy_cache_lock_timeout 10m;
    proxy_ignore_headers Cache-Control Expires Set-Cookie X-Accel-Expires;
    proxy_hide_header Set-Cookie;
EOF
		else
			echo "    proxy_cache off;"
		fi
		echo "    proxy_set_header Host ${hosts[$i]};"
		echo "    proxy_ssl_name ${hosts[$i]};"
		echo "    proxy_pass ${schemes[$i]}://$up$i${prefixes[$i]}$uri;"
		[ -z "$next" ] || echo "    $next"
		echo "}"
	done
}

gen_upstreams() {   # gen_upstreams NAME P
	local -n hosts=${2}_HOST ports=${2}_PORT
	local i
	for i in "${!hosts[@]}"; do echo "upstream $1$i { server ${hosts[$i]}:${ports[$i]}; keepalive 8; }"; done
}

banner() { echo "# Generated by arch-pkgcache-setup.sh; rerun the script to change it. $1"; }

gen_main() {
	local listen=${LISTEN:+$LISTEN:}$PORT c
	cat <<EOF
$(banner "The cache and the server; each distribution is in http.d/ and server.d/.")
user http;
worker_processes auto;
daemon off;
pid /run/pkgcache-nginx.pid;
error_log stderr warn;

events { worker_connections 2048; }

http {
    default_type application/octet-stream;
    sendfile on;
    tcp_nopush on;
    server_tokens off;

    log_format pkgcache '\$remote_addr "\$request" \$status \$body_bytes_sent cache=\$upstream_cache_status mirror=\$pkgcache_mirror up=\$upstream_addr t=\$request_time';
    access_log syslog:server=unix:/dev/log,tag=pkgcache,nohostname pkgcache;

    # Every write stays on the filestore: no copy from /var/lib/nginx.
    client_body_temp_path $DATA/tmp/body;
    proxy_temp_path $DATA/tmp/proxy 1 2;
    fastcgi_temp_path $DATA/tmp/fastcgi;
    uwsgi_temp_path $DATA/tmp/uwsgi;
    scgi_temp_path $DATA/tmp/scgi;

    # Size: $FS_PCT% of $MOUNT; LRU eviction also keeps $MIN_FREE_PCT% of it free.
    # Age: a file not requested for $MAX_AGE_DAYS days is deleted (inactive).
    proxy_cache_path $DATA/cache levels=1:2 keys_zone=pkgcache:64m
                     max_size=$(mib "$CACHE_BYTES")m min_free=$(mib "$MIN_FREE_BYTES")m
                     inactive=${MAX_AGE_DAYS}d use_temp_path=off;

    include http.d/*.conf;

    server {
        listen $listen;
        server_name _;
EOF
	for c in "${ALLOW[@]}"; do echo "        allow $c;"; done
	[ ${#ALLOW[@]} -eq 0 ] || echo "        deny all;"
	cat <<EOF

        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 4;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_connect_timeout 10s;
        proxy_read_timeout 120s;
        proxy_intercept_errors on;
        recursive_error_pages on;
        add_header X-Cache-Status \$upstream_cache_status always;
        add_header X-Pkgcache-Mirror \$pkgcache_mirror always;

        # One file per distribution. Arch's catch-all (location /) only takes what no regex location matched.
        include server.d/*.conf;
    }
}
EOF
}

# gen_file KIND DIST: the content of http.d/DIST.conf or server.d/DIST.conf
gen_file() {
	case "$1/$2" in
	http/arch) banner "Arch's upstreams."; gen_upstreams mirror A ;;
	http/debian) banner "Debian's upstreams."; gen_upstreams deb D ;;
	http/fedora)
		banner "Fedora's upstreams; /fedora/<path> is <mirror's path>/<path> upstream (the raw request URI keeps every byte)."
		gen_upstreams fed F
		echo 'map $request_uri $fedora_path { "~^/fedora(?<fp>/.*)$" $fp; default ""; }'
		;;
	server/arch)
		banner "Arch: packages are cached under their path, so every mirror shares one copy; databases are never cached."
		gen_chain pkg "~ $PKG_RE" cache mirror A '$request_uri'
		gen_chain raw / raw mirror A '$request_uri'
		;;
	server/debian)
		banner "Debian: packages and by-hash/ files are cached; Release, InRelease and Packages always come fresh."
		gen_chain debpkg "~ $DEB_RE" cache deb D '$request_uri'
		gen_chain debraw "~ ^/debian(-security)?/" raw deb D '$request_uri'
		;;
	server/fedora)
		banner "Fedora: packages and repodata/<hash>-* files are cached; repomd.xml always comes fresh."
		gen_chain fedpkg "~ $RPM_RE" cache fed F '$fedora_path'
		gen_chain fedraw "~ ^/fedora/" raw fed F '$fedora_path'
		;;
	esac
}

gen_unit() {
	local guard=""
	[ "$MOUNT" = / ] || guard="ExecStartPre=/usr/bin/mountpoint -q $MOUNT"
	cat <<EOF
# Generated by arch-pkgcache-setup.sh.
[Unit]
Description=Package cache for Arch, Debian and Fedora (nginx) on $MOUNT
Wants=network-online.target
After=network-online.target
RequiresMountsFor=$DATA

[Service]
$guard
ExecStartPre=/usr/bin/test -d $DATA/cache
ExecStartPre=/usr/bin/nginx -t -q -c $CONF_DIR/nginx.conf
ExecStart=/usr/bin/nginx -c $CONF_DIR/nginx.conf
ExecReload=/usr/bin/nginx -t -q -c $CONF_DIR/nginx.conf
ExecReload=/usr/bin/nginx -s reload -c $CONF_DIR/nginx.conf
KillMode=mixed
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
}

# stage DIR: the whole configuration, as it should be, under DIR (nginx.conf, http.d/, server.d/)
stage() {
	local d k
	install -d -m 0755 "$1" "$1/http.d" "$1/server.d"
	gen_main >"$1/nginx.conf"
	for d in "${DISTS[@]}"; do
		for k in http server; do gen_file "$k" "$d" >"$1/$k.d/$d.conf"; done
	done
}

# sync STAGE: make the live configuration equal to STAGE, file by file; prints each change and sets CONF_CHANGED
CONF_CHANGED=0
sync_conf() {
	local f rel
	install -d -m 0755 "$CONF_DIR" "$CONF_DIR/http.d" "$CONF_DIR/server.d"
	while IFS= read -r f; do
		rel=${f#"$1"/}
		if ! cmp -s "$f" "$CONF_DIR/$rel"; then
			install -m 0644 "$f" "$CONF_DIR/$rel.new" && mv "$CONF_DIR/$rel.new" "$CONF_DIR/$rel"
			note "wrote   $CONF_DIR/$rel"
			CONF_CHANGED=1
		fi
	done < <(find "$1" -type f -name '*.conf' | sort)
	# a distribution left out loses its files; nothing else in these directories is ours to delete
	for f in "$CONF_DIR"/http.d/*.conf "$CONF_DIR"/server.d/*.conf; do
		[ -f "$f" ] || continue
		rel=${f#"$CONF_DIR"/}
		[ -f "$1/$rel" ] && continue
		rm -f "$f"
		note "removed $f"
		CONF_CHANGED=1
	done
	if [ -f "$CONF_DIR/squid.conf" ]; then
		rm -f "$CONF_DIR/squid.conf"
		note "removed $CONF_DIR/squid.conf (squid is no longer used)"
		CONF_CHANGED=1
	fi
	[ "$CONF_CHANGED" = 1 ] || note "unchanged: $CONF_DIR/"
}

UNIT_CHANGED=0
sync_unit() {
	local tmp
	tmp=$(mktemp)
	gen_unit >"$tmp"
	if cmp -s "$tmp" "$UNIT"; then
		note "unchanged: $UNIT"
		rm -f "$tmp"
	else
		install -d -m 0755 "$(dirname "$UNIT")"
		install -m 0644 "$tmp" "$UNIT.new" && mv "$UNIT.new" "$UNIT"
		rm -f "$tmp"
		note "wrote   $UNIT"
		UNIT_CHANGED=1
	fi
}

case "$ACTION" in
plan) plan; exit 0 ;;
print)
	echo "### $CONF_DIR/nginx.conf"; gen_main
	for d in "${DISTS[@]}"; do
		for k in http server; do echo; echo "### $CONF_DIR/$k.d/$d.conf"; gen_file "$k" "$d"; done
	done
	echo; echo "### $UNIT"; gen_unit
	exit 0
	;;
esac

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

if [ "$ACTION" = config ]; then
	stage "$STAGE"
	echo "== configuration"
	sync_conf "$STAGE"
	sync_unit
	exit 0
fi

# ---- install ----------------------------------------------------------------
[ "$(id -u)" = 0 ] || die "install needs root (try --plan first)"
if [ ${#problems[@]} -gt 0 ]; then
	plan
	die "fix the filestore problems above first"
fi
command -v pacman >/dev/null || die "this is not an Arch Linux system"

if pacman -Q nginx >/dev/null 2>&1; then
	echo "== nginx: installed ($(pacman -Q nginx | cut -d' ' -f2))"
else
	echo "== installing nginx"
	pacman -S --needed --noconfirm nginx
fi
id http >/dev/null 2>&1 || die "user http does not exist after installing nginx"

echo "== $DATA"
install -d -m 0755 "$CACHE_DIR"
[ "$(findmnt -n -o TARGET --target "$CACHE_DIR")" = "$MOUNT" ] || die "$CACHE_DIR left $MOUNT"
for d in "$DATA" "$DATA/cache" "$DATA/tmp" "$DATA/tmp/body" "$DATA/tmp/proxy" "$DATA/tmp/fastcgi" "$DATA/tmp/uwsgi" "$DATA/tmp/scgi"; do
	install -d -m 0750 -o http -g http "$d"
done
[ ! -d "$CACHE_DIR/squid" ] || note "the old squid cache in $CACHE_DIR/squid is unused; remove it when you like: rm -rf $CACHE_DIR/squid"

echo "== configuration"
stage "$STAGE"
# test the new configuration before any live file changes: a bad one leaves the running cache as it was
nginx -t -q -c "$STAGE/nginx.conf" || die "nginx rejects the new configuration; nothing was changed"
sync_conf "$STAGE"
sync_unit

echo "== service"
systemctl is-enabled --quiet nginx.service 2>/dev/null && warn "the stock nginx.service is enabled; make sure it does not listen on port $PORT"
systemctl is-enabled --quiet squid.service 2>/dev/null && warn "squid.service is enabled; make sure it does not listen on port $PORT"
[ "$UNIT_CHANGED" = 0 ] || systemctl daemon-reload
systemctl is-enabled --quiet pkgcache.service || { systemctl enable --quiet pkgcache.service; note "enabled pkgcache.service"; }
if [ "$UNIT_CHANGED" = 1 ] || ! systemctl is-active --quiet pkgcache.service; then
	systemctl restart pkgcache.service
	note "started pkgcache.service"
	sleep 2
elif [ "$CONF_CHANGED" = 1 ]; then
	systemctl reload pkgcache.service
	note "reloaded pkgcache.service"
	sleep 1
else
	note "unchanged: pkgcache.service left running"
fi
systemctl is-active --quiet pkgcache.service || { systemctl --no-pager --lines=10 status pkgcache.service; die "pkgcache.service is not running"; }

echo "== checking a fetch through the cache"
checks=(arch)
[ ${#D_HOST[@]} -eq 0 ] || checks+=(debian debian-security)
[ ${#F_HOST[@]} -eq 0 ] || checks+=(fedora)
if ! run_check "http://127.0.0.1:$PORT" "${checks[@]}"; then
	check_hint
	die "the cache does not serve every distribution it was set up for"
fi

me=$(hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname)   # a minimal Arch has no hostname command
cat <<EOF

Done. Point clients at this cache with:
  arch-pacman-use-cache.sh --server http://$me:$PORT
$([ ${#D_HOST[@]} -eq 0 ] || echo "  debian-apt-use-cache.sh --server http://$me:$PORT")
$([ ${#F_HOST[@]} -eq 0 ] || echo "  fedora-dnf-use-cache.sh --server http://$me:$PORT")
Check:  arch-pkgcache-setup.sh --check       (any time; one line per distribution)
Logs:   journalctl -u pkgcache -t pkgcache    (each request shows cache=HIT or MISS and the mirror)
EOF
