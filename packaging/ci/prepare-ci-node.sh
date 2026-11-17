#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Prepare a CI node (a Forgejo runner host) for the dmzd workflows, in root mode:
#
#   prepare-ci-node.sh plan      print the steps and what each would change; changes nothing (needs no root)
#   prepare-ci-node.sh host      the host package git (pacman -S --needed); docker (and its service) ONLY with --docker, on the docker CI node
#   prepare-ci-node.sh cache     the Go module cache and the Go build cache directories on the node
#   prepare-ci-node.sh image     build the CI image (packaging/ci/Dockerfile.ci: the Arch base ci.yml pins plus the toolchain)
#   prepare-ci-node.sh runner    print the lines for the runner's config.yaml that mount the caches into every job container (edit the file by hand, then restart the runner)
#   prepare-ci-node.sh check     the directories exist, the image is there, and a container sees both caches
#   prepare-ci-node.sh prune     delete build-cache files not read for DMZD_CI_PRUNE_DAYS (default 14) days
#   prepare-ci-node.sh all       host, cache, image, runner, check
#
# Settings (environment): DMZD_CI_CACHE (default /srv/ci-cache), DMZD_CI_IMAGE (default dmzd-ci), DMZD_CI_IMAGE_TAG (default YYYY.MM).
# Options: --docker  with the host step (or all): install docker too. Docker is needed only where container jobs run (the `docker` runner label); a host-mode
#          node (every rig node) never has it. The image and check steps need it and say so when it is missing.
# The script never edits the runner's config file and never starts or stops the runner. Run it as root on each CI node; every step can be run again.
# It refuses the steps that change the node (host, cache, image, prune, all) on a rig node (hosta, hostb, hostc, cli*, clic, cliw, sa-*, with or without the
# dmz-test prefix, and the names of 2026-11-17: rig1-*, rig2-*, rig1b-*, rig-sa-*): they have no docker, no CI image and no job-container caches. DMZD_CI_FORCE=1 overrides the refusal.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
cache=${DMZD_CI_CACHE:-/srv/ci-cache}
image=${DMZD_CI_IMAGE:-dmzd-ci}
tag=${DMZD_CI_IMAGE_TAG:-$(date +%Y.%m)}
prune_days=${DMZD_CI_PRUNE_DAYS:-14}
# the base the workflows pin: one place, read from ci.yml so the image cannot drift from it
base=$(sed -n 's/^ *image: \(archlinux:[^ ]*\).*/\1/p' "$repo/.forgejo/workflows/ci.yml" 2>/dev/null | head -1)
base=${base:-archlinux:base-20261101.0.620205}

die() { echo "prepare-ci-node: $*" >&2; exit 1; }
machine_name() {   # the short host name without dmz-test / dmz- (DMZD_CI_HOSTNAME replaces the machine's name, for the tests)
    local h="${DMZD_CI_HOSTNAME:-}"
    if [ -z "$h" ] && command -v hostname >/dev/null 2>&1; then h="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"; fi
    [ -n "$h" ] || h="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
    h="${h%%.*}"
    case "$h" in dmz-test-*) h="${h#dmz-test-}" ;; dmz-test*) h="${h#dmz-test}" ;; dmz-*) h="${h#dmz-}" ;; esac
    echo "$h"
}
refuse_rig_node() {
    [ "${DMZD_CI_FORCE:-0}" = 1 ] && return 0
    local n; n="$(machine_name)"
    case "$n" in host*|cli*|sa-*|rig1-*|rig2-*|rig1b-*|rig-sa-*) die "'$n' is a rig node: rig nodes run host-mode jobs and have no docker, no CI image and no job-container caches (DMZD_CI_FORCE=1 overrides)" ;; esac
}
need_docker() {
    command -v docker >/dev/null 2>&1 || die "$1: docker is not installed. Container jobs (the docker runner label) need it; a host-mode node does not. On the docker CI node: $0 host --docker"
}
need_root() {
    [ "${DMZD_CI_PREP_ROOT_CHECK:-1}" = 0 ] || [ "$(id -u)" = 0 ] || die "this step changes the node: run it as root (sudo $0 $1)"
}

mounts="-v $cache/gomod:/root/go/pkg/mod -v $cache/gobuild:/root/.cache/go-build"

step_plan() {
    cat <<EOF
prepare-ci-node plan (nothing is changed):
  host    pacman -S --needed git; with --docker also docker and systemctl enable --now docker (the docker CI node only)
  cache   mkdir -p $cache/gomod $cache/gobuild (mode 0755, root)
  image   docker build -t $image:$tag -t $image:latest from $here/Dockerfile.ci (base $base)
  runner  print the config.yaml lines: container.options "$mounts" and valid_volumes "$cache/**"
  check   directories, image, and a container that sees both caches
  prune   remove build-cache files not read for $prune_days days
EOF
}

step_host() {
    need_root host
    refuse_rig_node
    command -v pacman >/dev/null 2>&1 || die "host: this step is for Arch nodes (pacman not found)"
    pacman -S --noconfirm --needed git
    if [ "$with_docker" = 1 ]; then
        pacman -S --noconfirm --needed docker
        systemctl enable --now docker
    elif ! command -v docker >/dev/null 2>&1; then
        echo "host: no docker here, and none was asked for (--docker); fine for a host-mode node"
    fi
}

step_cache() {
    need_root cache
    refuse_rig_node
    mkdir -p "$cache/gomod" "$cache/gobuild"
    chmod 0755 "$cache" "$cache/gomod" "$cache/gobuild"
    echo "cache: $cache/gomod (the Go module cache) and $cache/gobuild (the Go build cache) are ready"
}

step_image() {
    need_root image
    refuse_rig_node
    need_docker image
    ctx=$(mktemp -d)
    trap 'rm -rf "$ctx"' EXIT
    docker build --build-arg "BASE=$base" -t "$image:$tag" -t "$image:latest" -f "$here/Dockerfile.ci" "$ctx"
    echo "image: $image:$tag built; a workflow uses it with  container: image: $image:latest  (the runner uses a local image and does not pull it)"
}

step_runner() {
    cat <<EOF
# Add to the runner's config.yaml (forgejo-runner), then restart the runner. Every job container then shares the node's caches.
# Go locks both caches, so parallel jobs (runner.capacity above 1) are safe.
container:
  options: "$mounts"
  valid_volumes:
    - $cache/**
EOF
}

step_check() {
    [ -d "$cache/gomod" ] && [ -d "$cache/gobuild" ] || die "check: $cache/gomod or $cache/gobuild is missing (run the cache step)"
    need_docker check
    docker image inspect "$image:latest" >/dev/null 2>&1 || die "check: image $image:latest is missing (run the image step)"
    # shellcheck disable=SC2086
    docker run --rm $mounts "$image:latest" sh -c 'go version && test "$(go env GOMODCACHE)" = /root/go/pkg/mod && test "$(go env GOCACHE)" = /root/.cache/go-build && touch /root/go/pkg/mod/.ci-probe /root/.cache/go-build/.ci-probe' \
        || die "check: a container does not see the caches"
    rm -f "$cache/gomod/.ci-probe" "$cache/gobuild/.ci-probe"
    echo "check: ok"
}

step_prune() {
    need_root prune
    refuse_rig_node
    [ -d "$cache/gobuild" ] || die "prune: $cache/gobuild does not exist"
    find "$cache/gobuild" -type f -atime "+$prune_days" -delete
    echo "prune: build-cache files not read for $prune_days days are removed"
}

step=${1:-}; with_docker=0
shift || true
for o in "$@"; do
    case "$o" in --docker) with_docker=1 ;; *) echo "usage: $0 plan|host|cache|image|runner|check|prune|all [--docker]" >&2; exit 2 ;; esac
done
case "$step" in
plan) step_plan ;;
host) step_host ;;
cache) step_cache ;;
image) step_image ;;
runner) step_runner ;;
check) step_check ;;
prune) step_prune ;;
all) step_host; step_cache; step_image; step_runner; step_check ;;
*) echo "usage: $0 plan|host|cache|image|runner|check|prune|all [--docker]" >&2; exit 2 ;;
esac
