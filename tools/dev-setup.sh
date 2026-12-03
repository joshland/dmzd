#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Install what dmzd needs to build, to run `make check` and to run the local functional tests on Arch Linux.
#
#   tools/dev-setup.sh [--list] [--dry-run] [--core | --all]
#
#     --list      print the packages by group and stop (no sudo, changes nothing)
#     --dry-run   check that every package exists in the repositories and show what pacman would install; installs nothing
#     --core      only what `make check` and `make build` need
#     --all       everything below (the default)
#
# The groups:
#   core         go, make, git, python with pytest and PyYAML, gzip and xz (the release tarball), zig (the Kea hook)
#   functional   the real daemons and tools the local functional tests drive in unprivileged namespaces: BIRD (R-RTG-5..7, R-BGP), chrony (R-TIME-16),
#                Kea, dhcp-helper, keepalived, nftables, iptables (its nft variant), WireGuard, strongSwan (swanctl, charon: the IPsec bed, R-IPSEC-20), dnsdist, knot-resolver, conntrack-tools, tcpdump, iproute2
#   browser      node.js and Chromium: the browser migrator and the webbs import test (R-WEB-16)
#
# Notes
#   * Run it as your normal user; it uses sudo only for the pacman install.
#   * Zig: the Kea hook needs exactly Zig 0.17.x (docs/dev/DEPS.md). The Arch `zig` package moves on; if it is no longer 0.17, `make hook` and `make check` say so
#     and skip the hook tests. The script prints the version it finds.
#   * After a kernel update, reboot: the netfilter modules (nft_nat, nft_ct, nft_limit, nft_log) of the running kernel are gone until you do, and the
#     tests that need them (internal/netns, R-FW-40) skip. The script warns when the running kernel has no module directory.
#   * staticcheck and govulncheck are `tool` directives of go.mod; `go mod download` fetches them (done at the end).
set -eu

core=(go make git python python-pytest python-yaml gzip xz zig)
functional=(bird chrony kea dhcp-helper keepalived nftables iptables wireguard-tools dnsdist knot-resolver conntrack-tools tcpdump iproute2 util-linux procps-ng strongswan)
browser=(nodejs chromium)

mode=install group=all
for a in "$@"; do
  case "$a" in
    --list) mode=list;;
    --dry-run) mode=dry;;
    --core) group=core;;
    --all) group=all;;
    -h|--help) sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "unknown option: $a (try --help)" >&2; exit 2;;
  esac
done

pkgs=("${core[@]}")
[ "$group" = all ] && pkgs+=("${functional[@]}" "${browser[@]}")

if [ "$mode" = list ]; then
  echo "core:       ${core[*]}"
  if [ "$group" = all ]; then echo "functional: ${functional[*]}"; echo "browser:    ${browser[*]}"; fi
  exit 0
fi

command -v pacman >/dev/null 2>&1 || { echo "this script is for Arch Linux (pacman not found)" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || { echo "run it as your normal user, not root (it calls sudo for pacman)" >&2; exit 1; }

echo "== checking that every package exists"
missing=()
for p in "${pkgs[@]}"; do pacman -Si "$p" >/dev/null 2>&1 || missing+=("$p"); done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "not found in the repositories: ${missing[*]}" >&2
  echo "run 'sudo pacman -Sy' (or update the system) and try again; if a name changed on Arch, fix this script." >&2
  exit 1
fi

if [ "$mode" = dry ]; then
  echo "== dry run: pacman would install (already installed ones are skipped)"
  pacman -S --needed --print-format '%n %v' "${pkgs[@]}" 2>/dev/null || true
  exit 0
fi

echo "== installing: ${pkgs[*]}"
sudo pacman -S --needed "${pkgs[@]}"

echo "== Go tools of go.mod (staticcheck, govulncheck)"
( cd "$(dirname "$0")/.." && go mod download && go tool staticcheck -version )

echo "== versions"
command -v go >/dev/null && go version
command -v zig >/dev/null && echo "zig $(zig version) (the hook needs 0.17.x)"
command -v bird >/dev/null && bird --version 2>&1 | head -1
command -v kea-dhcp4 >/dev/null && echo "kea $(kea-dhcp4 -V 2>&1 | head -1)"
command -v node >/dev/null && echo "node $(node --version)"

if [ ! -d "/lib/modules/$(uname -r)" ]; then
  echo
  echo "WARNING: /lib/modules/$(uname -r) does not exist: the running kernel's modules were replaced by an update."
  echo "Reboot into the new kernel; until then nft NAT/ct/limit/log tests (internal/netns, R-FW-40) skip."
fi

echo
echo "Done. Try:  make check"
