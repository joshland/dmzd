#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# arch-pkgcache-setup.sh: turn an Arch Linux box into a caching mirror for
# Arch packages, with the cache on a filestore you mount.
#
# Backends:
#   nginx (default, recommended)
#     - It is a reverse proxy, so its upstream mirrors can be HTTPS.
#     - With several mirrors, a 404 or a dead mirror falls through to the next.
#     - Files not requested for --max-age-days are deleted (inactive=), and a
#       cached file older than that is fetched again before it is served.
#   squid
#     - It runs in accelerator (reverse) mode, so upstreams can be HTTPS.
#     - A file older than --max-age-days is revalidated with the mirror before
#       it is served, but squid has no age-based delete. Old files leave the
#       disk only by size-based LRU eviction.
#     - It falls over to the next mirror only when a mirror is unreachable,
#       never on a 404.
#
# Either way, clients point pacman at the cache as a mirror, using
# arch-pacman-use-cache.sh:
#   Server = http://<cache>:<port>/$repo/os/$arch
#
# Debian and Fedora too (2026-12-15), on the same port, unless --no-debian or --no-fedora:
#   /debian/ and /debian-security/   Debian; apt clients: debian-apt-use-cache.sh
#   /fedora/                         Fedora; dnf clients: fedora-dnf-use-cache.sh
#
# Each distribution has 1 to 3 upstream mirrors, tried in order: a 404 or a dead mirror falls through to the next (nginx), so one bad
# mirror never takes a distribution down (2026-12-26: a single Fedora default that the cache host could not reach answered every
# /fedora/ request with a 502). Defaults:
#   arch    geo, fastly and london.mirror.pkgbuild.com
#   debian  deb.debian.org (Fastly), cdn-aws.deb.debian.org (CloudFront); both serve /debian/ and /debian-security/ at their root
#   fedora  dl.fedoraproject.org, mirrors.kernel.org, mirror.math.princeton.edu (squid keeps only mirrors.kernel.org: it cannot
#           rewrite a path, and only that one serves the tree at /fedora)
#
# Only package files are cached: *.pkg.tar.* (with their .sig), *.deb, *.rpm,
# and the index files whose name is their checksum (Debian's by-hash/, Fedora's
# repodata/<hash>-*), which never change under the same name. Repo databases
# (*.db, *.files, Release, InRelease, Packages, repomd.xml) always come fresh
# from the mirror, so clients never see a stale package list.
#
# Filesystem rules, enforced by this script:
#   - --cache-dir sits on a filesystem you mount for the cache. The root
#     filesystem is refused unless --allow-rootfs is given.
#   - The cache, the in-flight temp files and squid's swap state all live in
#     <cache-dir>/<backend>/ on that one filesystem. Nothing is copied across
#     filesystems, and nothing spills onto / while the mount is missing.
#   - The cache's size is a share of that filesystem (--fs-percent, default
#     80). nginx also keeps --min-free-percent free and evicts before the
#     filesystem fills.
#   - pkgcache.service refuses to start when the filestore is not mounted
#     (RequiresMountsFor= and a mountpoint check).
#
# Usage: run with --plan first. It changes nothing and prints what it would do,
# and what the filestore still needs. Then run it again without --plan, as root.
set -euo pipefail

BACKEND=nginx
CACHE_DIR=""
PORT=3142
LISTEN=""
MAX_AGE_DAYS=14
FS_PCT=80
MIN_FREE_PCT=5
MAX_OBJ_MB=4096
MIRRORS=()
DEB_MIRRORS=()
FED_MIRRORS=()
WITH_DEBIAN=1
WITH_FEDORA=1
ALLOW=()
ACTION=install
ALLOW_ROOTFS=0

UNIT=/etc/systemd/system/pkgcache.service
CONF_DIR=/etc/pkgcache

usage() {
	cat <<'EOF'
Usage: arch-pkgcache-setup.sh --cache-dir PATH [options]

  --cache-dir PATH        filestore mountpoint (or a directory on it) for the cache
  --backend nginx|squid   caching server (default nginx)
  --port N                listen port (default 3142)
  --listen ADDR           listen address (default all addresses)
  --mirror URL            upstream mirror; repeat for fallbacks, in order.
                          Base URL or mirrorlist form, e.g.
                          https://geo.mirror.pkgbuild.com/$repo/os/$arch
                          (default: geo, fastly, then london.mirror.pkgbuild.com)
  --debian-mirror URL     Debian upstream; repeat for fallbacks. A host that serves /debian/ and
                          /debian-security/ at its root (default deb.debian.org, then
                          cdn-aws.deb.debian.org)
  --fedora-mirror URL     Fedora upstream; repeat for fallbacks. The URL of the tree that holds
                          releases/ and updates/ (default dl.fedoraproject.org/pub/fedora/linux,
                          mirrors.kernel.org/fedora, mirror.math.princeton.edu/pub/fedora/linux);
                          squid needs its path to be /fedora (it cannot rewrite paths)
                          Each distribution takes 1 to 3 mirrors.
  --no-debian, --no-fedora  serve Arch only (or leave one of them out)
  --allow CIDR            client network allowed; repeat (default: any; the firewall decides)
  --max-age-days N        cache lifetime in days (default 14)
  --fs-percent N          cache size as a share of the filestore (default 80)
  --min-free-percent N    nginx: evict to keep this much of the filesystem free (default 5)
  --max-object-mb N       largest file cached (default 4096)
  --allow-rootfs          allow a cache directory on the root filesystem
  --plan                  check the filestore and print the plan; change nothing
  --print-config          print the generated server config and unit; change nothing
  -h, --help
EOF
}

die() { echo "error: $*" >&2; exit 1; }
warn() { echo "warning: $*" >&2; }
note() { echo "  $*"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--cache-dir) CACHE_DIR=${2:?}; shift 2 ;;
	--backend) BACKEND=${2:?}; shift 2 ;;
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
	--max-object-mb) MAX_OBJ_MB=${2:?}; shift 2 ;;
	--allow-rootfs) ALLOW_ROOTFS=1; shift ;;
	--plan) ACTION=plan; shift ;;
	--print-config) ACTION=print; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
done

[ -n "$CACHE_DIR" ] || { usage >&2; die "--cache-dir is required"; }
case "$BACKEND" in nginx | squid) ;; *) die "--backend must be nginx or squid" ;; esac
for v in PORT MAX_AGE_DAYS FS_PCT MIN_FREE_PCT MAX_OBJ_MB; do
	[[ ${!v} =~ ^[0-9]+$ ]] || die "$v must be a whole number"
done
[ "$FS_PCT" -ge 10 ] && [ "$FS_PCT" -le 95 ] || die "--fs-percent must be 10..95"
[ $((FS_PCT + MIN_FREE_PCT)) -le 100 ] || die "--fs-percent plus --min-free-percent exceeds 100"
[ "$MAX_AGE_DAYS" -ge 1 ] || die "--max-age-days must be at least 1"
# 1 to 3 mirrors for each distribution: the first that answers serves, the others are its fallbacks
[ ${#MIRRORS[@]} -le 3 ] || die "at most 3 --mirror (Arch) are allowed: ${#MIRRORS[@]} given"
[ ${#DEB_MIRRORS[@]} -le 3 ] || die "at most 3 --debian-mirror are allowed: ${#DEB_MIRRORS[@]} given"
[ ${#FED_MIRRORS[@]} -le 3 ] || die "at most 3 --fedora-mirror are allowed: ${#FED_MIRRORS[@]} given"
[ ${#MIRRORS[@]} -gt 0 ] || MIRRORS=(https://geo.mirror.pkgbuild.com https://fastly.mirror.pkgbuild.com https://london.mirror.pkgbuild.com)
[ ${#DEB_MIRRORS[@]} -gt 0 ] || DEB_MIRRORS=(https://deb.debian.org https://cdn-aws.deb.debian.org)
if [ ${#FED_MIRRORS[@]} -eq 0 ]; then
	# squid cannot rewrite the path, so it keeps only the default that serves the tree at /fedora
	if [ "$BACKEND" = squid ]; then
		FED_MIRRORS=(https://mirrors.kernel.org/fedora)
	else
		FED_MIRRORS=(https://dl.fedoraproject.org/pub/fedora/linux https://mirrors.kernel.org/fedora https://mirror.math.princeton.edu/pub/fedora/linux)
	fi
fi
[ "$WITH_DEBIAN" = 1 ] || DEB_MIRRORS=()
[ "$WITH_FEDORA" = 1 ] || FED_MIRRORS=()

case "$CACHE_DIR" in /*) ;; *) die "--cache-dir must be an absolute path" ;; esac
CACHE_DIR=${CACHE_DIR%/}
[ -n "$CACHE_DIR" ] || die "--cache-dir cannot be /"

# ---- mirrors: scheme, host, port, path prefix -------------------------------
M_SCHEME=() M_HOST=() M_PORT=() M_PREFIX=()
for m in "${MIRRORS[@]}"; do
	u=${m%%\$repo*}
	u=${u%/}
	[[ $u =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?(/.*)?$ ]] || die "cannot parse mirror URL: $m"
	s=${BASH_REMATCH[1]} h=${BASH_REMATCH[2]} p=${BASH_REMATCH[4]} pre=${BASH_REMATCH[5]:-}
	[ -n "$p" ] || { [ "$s" = https ] && p=443 || p=80; }
	M_SCHEME+=("$s") M_HOST+=("$h") M_PORT+=("$p") M_PREFIX+=("${pre%/}")
done
if [ "$BACKEND" = squid ]; then
	# squid cannot rewrite the path per peer: every mirror needs the same prefix.
	for pre in "${M_PREFIX[@]}"; do
		[ "$pre" = "${M_PREFIX[0]}" ] || die "squid: every --mirror must have the same path prefix (got '${M_PREFIX[0]}' and '$pre'); use nginx, or pick mirrors with matching paths"
	done
	CLIENT_PREFIX=${M_PREFIX[0]}
else
	CLIENT_PREFIX=""
fi

# Debian and Fedora upstreams, parsed the same way (D_* and F_* arrays). Clients ask for the upstream's own paths under /debian,
# /debian-security and /fedora; a Debian mirror is a bare host (its /debian/ is the client's), a Fedora mirror's path is mapped to /fedora.
D_SCHEME=() D_HOST=() D_PORT=() F_SCHEME=() F_HOST=() F_PORT=() F_PREFIX=()
for m in "${DEB_MIRRORS[@]}"; do
	[[ ${m%/} =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?$ ]] || die "--debian-mirror is a bare host URL such as https://deb.debian.org (it must serve /debian/ at its root): $m"
	p=${BASH_REMATCH[4]}; [ -n "$p" ] || { [ "${BASH_REMATCH[1]}" = https ] && p=443 || p=80; }
	D_SCHEME+=("${BASH_REMATCH[1]}") D_HOST+=("${BASH_REMATCH[2]}") D_PORT+=("$p")
done
for m in "${FED_MIRRORS[@]}"; do
	[[ ${m%/} =~ ^(https?)://([A-Za-z0-9.-]+)(:([0-9]+))?(/.*)?$ ]] || die "cannot parse --fedora-mirror: $m"
	p=${BASH_REMATCH[4]}; [ -n "$p" ] || { [ "${BASH_REMATCH[1]}" = https ] && p=443 || p=80; }
	pre=${BASH_REMATCH[5]:-}
	[ "$BACKEND" = nginx ] || [ "$pre" = /fedora ] || die "squid: a --fedora-mirror must have the path /fedora (got '$pre'); use nginx, or a mirror such as https://mirrors.kernel.org/fedora"
	F_SCHEME+=("${BASH_REMATCH[1]}") F_HOST+=("${BASH_REMATCH[2]}") F_PORT+=("$p") F_PREFIX+=("$pre")
done

# ---- the filestore ----------------------------------------------------------
existing=$CACHE_DIR
while [ ! -e "$existing" ]; do existing=$(dirname "$existing"); done
read -r MOUNT FSTYPE SOURCE < <(findmnt -n -o TARGET,FSTYPE,SOURCE --target "$existing")
read -r FS_SIZE FS_AVAIL < <(findmnt -n -b -o SIZE,AVAIL --target "$existing")
DATA=$CACHE_DIR/$BACKEND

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
nfs | nfs4 | cifs | smb3 | fuse.*) warn "$MOUNT is $FSTYPE. A network filesystem works for nginx but is slow, and squid's aufs store should be local. Prefer a local block device (iSCSI or a virtual disk) formatted xfs or ext4." ;;
overlay) problems+=("$MOUNT is an overlay filesystem; use a real one.") ;;
esac
if [ "$CACHE_BYTES" -gt "$room" ]; then
	warn "the cache may grow to $(human "$CACHE_BYTES") ($FS_PCT% of $MOUNT), but only $(human "$room") is free there now. Other data shares this filesystem.$([ "$BACKEND" = nginx ] && echo " nginx's min_free keeps $(human "$MIN_FREE_BYTES") free regardless.")"
fi

plan() {
	echo "== filestore"
	note "cache dir        $CACHE_DIR"
	note "filesystem       $MOUNT ($FSTYPE on $SOURCE)"
	note "size / free      $(human "$FS_SIZE") / $(human "$FS_AVAIL")"
	note "cache budget     $(human "$CACHE_BYTES") ($FS_PCT%)$([ "$BACKEND" = nginx ] && echo ", keep $(human "$MIN_FREE_BYTES") free ($MIN_FREE_PCT%)")"
	note "max age          $MAX_AGE_DAYS days"
	echo "== layout (all on $MOUNT)"
	if [ "$BACKEND" = nginx ]; then
		note "$DATA/cache   cached packages        (owner http:http, 0750)"
		note "$DATA/tmp     downloads in flight   (owner http:http, 0750)"
	else
		note "$DATA/cache   cached packages and swap.state  (owner proxy:proxy, 0750)"
	fi
	echo "== service"
	note "pkgcache.service: $BACKEND on ${LISTEN:-*}:$PORT, config in $CONF_DIR/"
	[ "$MOUNT" = / ] || note "starts only when $MOUNT is mounted"
	echo "== upstream mirrors, in order"
	for i in "${!MIRRORS[@]}"; do note "arch    ${M_SCHEME[$i]}://${M_HOST[$i]}:${M_PORT[$i]}${M_PREFIX[$i]}/"; done
	for i in "${!D_HOST[@]}"; do note "debian  ${D_SCHEME[$i]}://${D_HOST[$i]}:${D_PORT[$i]}/debian/ and /debian-security/"; done
	for i in "${!F_HOST[@]}"; do note "fedora  ${F_SCHEME[$i]}://${F_HOST[$i]}:${F_PORT[$i]}${F_PREFIX[$i]}/ (as /fedora/)"; done
	echo "== clients"
	note "arch-pacman-use-cache.sh --server 'http://<this-host>:$PORT$CLIENT_PREFIX/\$repo/os/\$arch'"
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
    - noatime is safe: neither nginx nor squid uses atime for eviction.
    - NFS: use 'nfs defaults,_netdev,nofail' (nginx only).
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

# gen_nginx_chain NAME FIRST-LOCATION cache|raw HOSTS SCHEMES PREFIXES|'' URI: one location per upstream of a distribution, the first one
# matched by FIRST-LOCATION and each later one a named fallback (@NAME1 ...) on a 404 or a dead mirror, as the Arch chains below.
gen_nginx_chain() {
	local name=$1 first=$2 kind=$3 uri=$7 i loc next pre upstream n
	local -n hosts=$4 schemes=$5
	n=${#hosts[@]}
	for i in "${!hosts[@]}"; do
		[ "$i" -eq 0 ] && loc="~ \"${first#\~ }\"" || loc="@$name$i"   # quoted: nginx needs it for a regex with { or }
		next=""; [ $((i + 1)) -lt "$n" ] && next="error_page 404 410 500 502 503 504 = @$name$((i + 1));"
		pre=""; if [ -n "$6" ]; then local -n prefixes=$6; pre=${prefixes[$i]}; fi
		upstream=${name:0:3}$i
		echo "        location $loc {"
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
			echo "            proxy_cache off;"
		fi
		cat <<EOF
            proxy_set_header Host ${hosts[$i]};
            proxy_ssl_name ${hosts[$i]};
            proxy_pass ${schemes[$i]}://$upstream$pre$uri;
            $next
        }
EOF
	done
}

gen_nginx() {
	local listen=${LISTEN:+$LISTEN:}$PORT zone=64 i n=${#MIRRORS[@]}
	cat <<EOF
# Generated by arch-pkgcache-setup.sh. Rerun the script to change it.
user http;
worker_processes auto;
daemon off;
pid /run/pkgcache-nginx.pid;
error_log stderr warn;

events { worker_connections 2048; }

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    sendfile on;
    tcp_nopush on;
    server_tokens off;

    log_format pkgcache '\$remote_addr "\$request" \$status \$body_bytes_sent cache=\$upstream_cache_status up=\$upstream_addr t=\$request_time';
    access_log syslog:server=unix:/dev/log,tag=pkgcache,nohostname pkgcache;

    # Every write stays on the filestore: no copy from /var/lib/nginx.
    client_body_temp_path $DATA/tmp/body;
    proxy_temp_path $DATA/tmp/proxy 1 2;

    # Size: $FS_PCT% of $MOUNT; LRU eviction also keeps $MIN_FREE_PCT% of it free.
    # Age: a file not requested for $MAX_AGE_DAYS days is deleted (inactive).
    proxy_cache_path $DATA/cache levels=1:2 keys_zone=pkgcache:${zone}m
                     max_size=$(mib "$CACHE_BYTES")m min_free=$(mib "$MIN_FREE_BYTES")m
                     inactive=${MAX_AGE_DAYS}d use_temp_path=off;

EOF
	for i in "${!MIRRORS[@]}"; do
		echo "    upstream mirror$i { server ${M_HOST[$i]}:${M_PORT[$i]}; keepalive 8; }"
	done
	for i in "${!D_HOST[@]}"; do
		echo "    upstream deb$i { server ${D_HOST[$i]}:${D_PORT[$i]}; keepalive 8; }"
	done
	for i in "${!F_HOST[@]}"; do
		echo "    upstream fed$i { server ${F_HOST[$i]}:${F_PORT[$i]}; keepalive 8; }"
	done
	# /fedora/<path> is <mirror's path>/<path> upstream; the raw request URI keeps every byte as the client sent it
	[ ${#F_HOST[@]} -eq 0 ] || echo '    map $request_uri $fedora_path { "~^/fedora(?<fp>/.*)$" $fp; default ""; }'
	cat <<EOF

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

EOF
	# Debian and Fedora first (regex locations are tried in order; the Arch ones below never match these paths).
	gen_nginx_chain debpkg "~ $DEB_RE" cache D_HOST D_SCHEME '' '$request_uri'
	gen_nginx_chain debraw "~ ^/debian(-security)?/" raw D_HOST D_SCHEME '' '$request_uri'
	gen_nginx_chain fedpkg "~ $RPM_RE" cache F_HOST F_SCHEME F_PREFIX '$fedora_path'
	gen_nginx_chain fedraw "~ ^/fedora/" raw F_HOST F_SCHEME F_PREFIX '$fedora_path'
	# Packages: cached under their path, so every mirror shares one copy.
	for i in "${!MIRRORS[@]}"; do
		local loc next=""
		[ "$i" -eq 0 ] && loc="~ $PKG_RE" || loc="@pkg$i"
		[ $((i + 1)) -lt "$n" ] && next="error_page 404 410 500 502 503 504 = @pkg$((i + 1));"
		cat <<EOF
        location $loc {
            proxy_cache pkgcache;
            proxy_cache_key \$uri;
            proxy_cache_valid 200 ${MAX_AGE_DAYS}d;
            proxy_cache_lock on;
            proxy_cache_lock_age 10m;
            proxy_cache_lock_timeout 10m;
            proxy_ignore_headers Cache-Control Expires Set-Cookie X-Accel-Expires;
            proxy_hide_header Set-Cookie;
            proxy_set_header Host ${M_HOST[$i]};
            proxy_ssl_name ${M_HOST[$i]};
            proxy_pass ${M_SCHEME[$i]}://mirror$i${M_PREFIX[$i]}\$request_uri;
            $next
        }
EOF
	done
	# Everything else (databases, signatures of databases, lastsync): never cached.
	for i in "${!MIRRORS[@]}"; do
		local loc next=""
		[ "$i" -eq 0 ] && loc="/" || loc="@raw$i"
		[ $((i + 1)) -lt "$n" ] && next="error_page 404 410 500 502 503 504 = @raw$((i + 1));"
		cat <<EOF
        location $loc {
            proxy_cache off;
            proxy_set_header Host ${M_HOST[$i]};
            proxy_ssl_name ${M_HOST[$i]};
            proxy_pass ${M_SCHEME[$i]}://mirror$i${M_PREFIX[$i]}\$request_uri;
            $next
        }
EOF
	done
	cat <<EOF
    }
}
EOF
}

gen_squid() {
	local listen=${LISTEN:+$LISTEN:}$PORT age_min=$((MAX_AGE_DAYS * 1440)) i
	cat <<EOF
# Generated by arch-pkgcache-setup.sh. Rerun the script to change it.
# Accelerator (reverse proxy) mode: clients use this host as a pacman mirror.
http_port $listen accel defaultsite=archmirror.pkgcache no-vhost
visible_hostname pkgcache
cache_effective_user proxy
pid_filename /run/pkgcache-squid.pid
coredump_dir $DATA
cache_log /var/log/squid/pkgcache.log
access_log syslog:daemon.info
logfile_rotate 0
shutdown_lifetime 5 seconds
via off
forwarded_for delete

acl debpath urlpath_regex ^/debian(-security)?/
acl fedpath urlpath_regex ^/fedora/

EOF
	for i in "${!MIRRORS[@]}"; do
		local tls=""
		[ "${M_SCHEME[$i]}" = https ] && tls="tls tls-default-ca"
		echo "cache_peer ${M_HOST[$i]} parent ${M_PORT[$i]} 0 no-query no-digest originserver $tls forceddomain=${M_HOST[$i]} connect-fail-limit=3 name=mirror$i"
		echo "cache_peer_access mirror$i deny debpath"
		echo "cache_peer_access mirror$i deny fedpath"
		echo "cache_peer_access mirror$i allow all"
	done
	# Debian and Fedora: their own peers, chosen by the path (squid cannot rewrite it: the client path is the upstream's)
	for i in "${!D_HOST[@]}"; do
		tls=""; [ "${D_SCHEME[$i]}" = https ] && tls="tls tls-default-ca"
		echo "cache_peer ${D_HOST[$i]} parent ${D_PORT[$i]} 0 no-query no-digest originserver $tls forceddomain=${D_HOST[$i]} connect-fail-limit=3 name=deb$i"
		echo "cache_peer_access deb$i allow debpath"
		echo "cache_peer_access deb$i deny all"
	done
	for i in "${!F_HOST[@]}"; do
		tls=""; [ "${F_SCHEME[$i]}" = https ] && tls="tls tls-default-ca"
		echo "cache_peer ${F_HOST[$i]} parent ${F_PORT[$i]} 0 no-query no-digest originserver $tls forceddomain=${F_HOST[$i]} connect-fail-limit=3 name=fed$i"
		echo "cache_peer_access fed$i allow fedpath"
		echo "cache_peer_access fed$i deny all"
	done
	cat <<EOF
never_direct allow all

EOF
	if [ ${#ALLOW[@]} -gt 0 ]; then
		for c in "${ALLOW[@]}"; do echo "acl clients src $c"; done
	else
		echo "acl clients src all"
	fi
	cat <<EOF
http_access allow clients
http_access deny all

# Only package files are cached; databases always come from the mirror.
acl pkgfiles urlpath_regex -i $PKG_RE
acl debfiles urlpath_regex $DEB_RE
acl rpmfiles urlpath_regex $RPM_RE
cache allow pkgfiles
cache allow debfiles
cache allow rpmfiles
cache deny all

# Size: $FS_PCT% of $MOUNT. Eviction is LRU (squid has no FIFO policy) between
# the low and high water marks.
cache_dir aufs $DATA/cache $(mib "$CACHE_BYTES") 16 256
cache_replacement_policy lru
cache_swap_low 90
cache_swap_high 95
maximum_object_size $MAX_OBJ_MB MB
cache_mem 256 MB
maximum_object_size_in_memory 1 MB

# Age: package files stay fresh for $MAX_AGE_DAYS days, then are revalidated with
# the mirror before they are served again.
refresh_pattern -i $PKG_RE $age_min 100% $age_min override-expire override-lastmod ignore-reload ignore-no-store ignore-private
refresh_pattern ${DEB_RE#^} $age_min 100% $age_min override-expire override-lastmod ignore-reload ignore-no-store ignore-private
refresh_pattern ${RPM_RE#^} $age_min 100% $age_min override-expire override-lastmod ignore-reload ignore-no-store ignore-private
refresh_pattern . 0 0% 0

# Fetch whole packages once: a resumed (Range) download or an aborted client
# still fills the cache, and concurrent clients share one upstream fetch.
range_offset_limit -1 pkgfiles
range_offset_limit -1 debfiles
range_offset_limit -1 rpmfiles
quick_abort_min -1 KB
collapsed_forwarding on
EOF
}

gen_unit() {
	local guard=""
	[ "$MOUNT" = / ] || guard="ExecStartPre=/usr/bin/mountpoint -q $MOUNT"
	cat <<EOF
# Generated by arch-pkgcache-setup.sh.
[Unit]
Description=Package cache for Arch, Debian and Fedora ($BACKEND) on $MOUNT
Wants=network-online.target
After=network-online.target
RequiresMountsFor=$DATA

[Service]
$guard
ExecStartPre=/usr/bin/test -d $DATA/cache
EOF
	if [ "$BACKEND" = nginx ]; then
		cat <<EOF
ExecStartPre=/usr/bin/nginx -t -q -c $CONF_DIR/nginx.conf
ExecStart=/usr/bin/nginx -c $CONF_DIR/nginx.conf
ExecReload=/usr/bin/nginx -s reload -c $CONF_DIR/nginx.conf
KillMode=mixed
EOF
	else
		cat <<EOF
ExecStartPre=/usr/bin/squid -k parse -f $CONF_DIR/squid.conf
ExecStart=/usr/bin/squid --foreground -sYC -f $CONF_DIR/squid.conf
ExecReload=/usr/bin/kill -HUP \$MAINPID
KillMode=mixed
EOF
	fi
	cat <<EOF
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
}

gen_conf() { if [ "$BACKEND" = nginx ]; then gen_nginx; else gen_squid; fi; }

case "$ACTION" in
plan) plan; exit 0 ;;
print)
	echo "### $CONF_DIR/$BACKEND.conf"; gen_conf
	echo; echo "### $UNIT"; gen_unit
	exit 0
	;;
esac

# ---- install ----------------------------------------------------------------
[ "$(id -u)" = 0 ] || die "install needs root (try --plan first)"
if [ ${#problems[@]} -gt 0 ]; then
	plan
	die "fix the filestore problems above first"
fi
command -v pacman >/dev/null || die "this is not an Arch Linux system"

echo "== installing $BACKEND"
pacman -S --needed --noconfirm "$BACKEND"
if [ "$BACKEND" = nginx ]; then OWNER=http; else OWNER=proxy; fi
id "$OWNER" >/dev/null 2>&1 || die "user $OWNER does not exist after installing $BACKEND"

echo "== preparing $DATA"
install -d -m 0755 "$CACHE_DIR"
[ "$(findmnt -n -o TARGET --target "$CACHE_DIR")" = "$MOUNT" ] || die "$CACHE_DIR left $MOUNT"
install -d -m 0750 -o "$OWNER" -g "$OWNER" "$DATA" "$DATA/cache"
if [ "$BACKEND" = nginx ]; then
	install -d -m 0750 -o "$OWNER" -g "$OWNER" "$DATA/tmp" "$DATA/tmp/body" "$DATA/tmp/proxy"
fi

echo "== writing $CONF_DIR/$BACKEND.conf and $UNIT"
install -d -m 0755 "$CONF_DIR"
gen_conf >"$CONF_DIR/$BACKEND.conf.new"
mv "$CONF_DIR/$BACKEND.conf.new" "$CONF_DIR/$BACKEND.conf"
gen_unit >"$UNIT"

if [ "$BACKEND" = nginx ]; then
	nginx -t -q -c "$CONF_DIR/nginx.conf"
	systemctl is-enabled --quiet nginx.service 2>/dev/null && warn "the stock nginx.service is enabled; make sure it does not listen on port $PORT"
else
	install -d -m 0750 -o proxy -g proxy /var/log/squid
	squid -k parse -f "$CONF_DIR/squid.conf"
	echo "== creating the squid cache directories"
	squid -z --foreground -f "$CONF_DIR/squid.conf"
	systemctl is-enabled --quiet squid.service 2>/dev/null && warn "the stock squid.service is enabled; make sure it does not listen on port $PORT"
fi

systemctl daemon-reload
systemctl enable pkgcache.service
systemctl restart pkgcache.service
sleep 2
systemctl --no-pager --lines=5 status pkgcache.service || die "pkgcache.service did not start"

echo "== checking a fetch through the cache"
failed=()
arch=$(uname -m)
url="http://127.0.0.1:$PORT$CLIENT_PREFIX/core/os/$arch/core.db"
if code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "$url") && [ "$code" = 200 ]; then
	echo "  core.db via the cache: HTTP 200"
else
	failed+=("core.db (Arch) answered HTTP ${code:-none}")
fi
for path in ${D_HOST[0]:+/debian/dists/stable/Release} ${F_HOST[0]:+/fedora/releases/}; do
	# once more after a pause: a mirror's first answer can fail on a box whose IPv6 address has no route (the bed's guests, 2026-12-15)
	if code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "http://127.0.0.1:$PORT$path") && [ "$code" = 200 ] ||
		{ sleep 3; code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "http://127.0.0.1:$PORT$path") && [ "$code" = 200 ]; }; then
		echo "  $path via the cache: HTTP 200"
	else
		failed+=("$path answered HTTP ${code:-none}")
	fi
done
if [ ${#failed[@]} -gt 0 ]; then
	for f in "${failed[@]}"; do echo "  FAILED: $f" >&2; done
	echo "  every mirror of that distribution failed from this host; the reason is in: journalctl -u pkgcache --since -10min | grep -iE 'upstream|SSL'" >&2
	echo "  (a TLS verify error, no route, or DNS). Rerun with other mirrors (--mirror, --debian-mirror, --fedora-mirror), or leave the" >&2
	echo "  distribution out (--no-debian, --no-fedora). The service stays running for the distributions that work." >&2
	die "the cache does not serve every distribution it was set up for"
fi

me=$(hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname)   # a minimal Arch has no hostname command
cat <<EOF

Done. Point clients at this cache with:
  arch-pacman-use-cache.sh --server 'http://$me:$PORT$CLIENT_PREFIX/\$repo/os/\$arch'
$([ ${#D_HOST[@]} -eq 0 ] || echo "  debian-apt-use-cache.sh --server http://$me:$PORT")
$([ ${#F_HOST[@]} -eq 0 ] || echo "  fedora-dnf-use-cache.sh --server http://$me:$PORT")
Logs:  journalctl -u pkgcache -t pkgcache    (each request shows cache=HIT or MISS)
Usage: du -sh $DATA/cache
EOF
