#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Prepare a CI node (a Forgejo runner host) for the dmzd workflows, in root mode:
#
#   prepare-ci-node.sh plan      print the steps and what each would change; changes nothing (needs no root)
#   prepare-ci-node.sh host      the host packages: docker and git (pacman -S --needed) and the docker service
#   prepare-ci-node.sh cache     the Go module cache and the Go build cache directories on the node
#   prepare-ci-node.sh image     build the CI image (packaging/ci/Dockerfile.ci: the Arch base ci.yml pins plus the toolchain)
#   prepare-ci-node.sh runner    print the lines for the runner's config.yaml that mount the caches into every job container (edit the file by hand, then restart the runner)
#   prepare-ci-node.sh check     the directories exist, the image is there, and a container sees both caches
#   prepare-ci-node.sh prune     delete build-cache files not read for DMZD_CI_PRUNE_DAYS (default 14) days
#   prepare-ci-node.sh all       host, cache, image, runner, check
#
# Settings (environment): DMZD_CI_CACHE (default /srv/ci-cache), DMZD_CI_IMAGE (default dmzd-ci), DMZD_CI_IMAGE_TAG (default YYYY.MM).
# The script never edits the runner's config file and never starts or stops the runner. Run it as root on each CI node; every step can be run again.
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
need_root() {
    [ "${DMZD_CI_PREP_ROOT_CHECK:-1}" = 0 ] || [ "$(id -u)" = 0 ] || die "this step changes the node: run it as root (sudo $0 $1)"
}

mounts="-v $cache/gomod:/root/go/pkg/mod -v $cache/gobuild:/root/.cache/go-build"

step_plan() {
    cat <<EOF
prepare-ci-node plan (nothing is changed):
  host    pacman -S --needed docker git; systemctl enable --now docker
  cache   mkdir -p $cache/gomod $cache/gobuild (mode 0755, root)
  image   docker build -t $image:$tag -t $image:latest from $here/Dockerfile.ci (base $base)
  runner  print the config.yaml lines: container.options "$mounts" and valid_volumes "$cache/**"
  check   directories, image, and a container that sees both caches
  prune   remove build-cache files not read for $prune_days days
EOF
}

step_host() {
    need_root host
    command -v pacman >/dev/null 2>&1 || die "host: this step is for Arch nodes (pacman not found)"
    pacman -S --noconfirm --needed docker git
    systemctl enable --now docker
}

step_cache() {
    need_root cache
    mkdir -p "$cache/gomod" "$cache/gobuild"
    chmod 0755 "$cache" "$cache/gomod" "$cache/gobuild"
    echo "cache: $cache/gomod (the Go module cache) and $cache/gobuild (the Go build cache) are ready"
}

step_image() {
    need_root image
    command -v docker >/dev/null 2>&1 || die "image: docker is not installed (run the host step)"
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
    command -v docker >/dev/null 2>&1 || die "check: docker is not installed"
    docker image inspect "$image:latest" >/dev/null 2>&1 || die "check: image $image:latest is missing (run the image step)"
    # shellcheck disable=SC2086
    docker run --rm $mounts "$image:latest" sh -c 'go version && test "$(go env GOMODCACHE)" = /root/go/pkg/mod && test "$(go env GOCACHE)" = /root/.cache/go-build && touch /root/go/pkg/mod/.ci-probe /root/.cache/go-build/.ci-probe' \
        || die "check: a container does not see the caches"
    rm -f "$cache/gomod/.ci-probe" "$cache/gobuild/.ci-probe"
    echo "check: ok"
}

step_prune() {
    need_root prune
    [ -d "$cache/gobuild" ] || die "prune: $cache/gobuild does not exist"
    find "$cache/gobuild" -type f -atime "+$prune_days" -delete
    echo "prune: build-cache files not read for $prune_days days are removed"
}

case "${1:-}" in
plan) step_plan ;;
host) step_host ;;
cache) step_cache ;;
image) step_image ;;
runner) step_runner ;;
check) step_check ;;
prune) step_prune ;;
all) step_host; step_cache; step_image; step_runner; step_check ;;
*) echo "usage: $0 plan|host|cache|image|runner|check|prune|all" >&2; exit 2 ;;
esac
