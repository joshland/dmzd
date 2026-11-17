#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The package requirements of the CI and rig machines, in one place (dev-setup.sh is for a developer's machine). Run it ON the machine, as root.
#
#   tools/ci-setup.sh --role ROLE [--list] [--dry-run]
#
#   --role rig-dut      a rig firewall (hosta, hostb, hostc, sa-a, sa-b, hosta-2, hostb-2): what dmzd's apply installs on demand (bird chrony conntrack-tools
#                       dhcpcd dnsdist ethtool iproute2 kea keepalived knot-resolver nftables radvd wireguard-tools) installed beforehand, so an apply does not
#                       wait for pacman, plus python for the suites and tcpdump, iperf3 and the DNS tools the checks call
#   --role rig-client   a rig client or the "internet" (cli1, cli2, cliw, clic, sa-cli, sa-isp, cli1-2, cliw-2): the load and probe tools (iperf3, hping for the
#                       SYN and fragment floods, nmap's nping, dig, tcpdump), the fixtures (bird for the BGP core, dhcp-helper for the relay test)
#   --role ci-runner    a Forgejo runner host with the `docker` label: docker and git (the job containers bring the toolchain: packaging/ci/prepare-ci-node.sh)
#   --list              print the packages of the role and stop (changes nothing, needs no root)
#   --dry-run           check that every package exists in the repositories and show what pacman would install
#
# The rig probe (.forgejo/workflows/rig-1b-probe.yml) judges a new node against the rig-dut list. Add a package here when a phase needs a tool, and nowhere else.
set -eu

common=(git curl python python-yaml iproute2 nftables tcpdump chrony conntrack-tools)
rig_dut=(bird dhcpcd dnsdist ethtool kea keepalived knot-resolver radvd wireguard-tools iperf3 bind)
rig_client=(iperf3 hping nmap bind bird dhcp-helper wireguard-tools)
ci_runner=(docker git)

role="" mode=install
while [ $# -gt 0 ]; do
  case "$1" in
    --role) role="${2:?--role needs rig-dut, rig-client or ci-runner}"; shift 2;;
    --list) mode=list; shift;;
    --dry-run) mode=dry; shift;;
    -h|--help) sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2;;
  esac
done

case "$role" in
  rig-dut) pkgs=("${common[@]}" "${rig_dut[@]}");;
  rig-client) pkgs=("${common[@]}" "${rig_client[@]}");;
  ci-runner) pkgs=("${ci_runner[@]}");;
  *) echo "usage: $0 --role rig-dut|rig-client|ci-runner [--list|--dry-run]" >&2; exit 2;;
esac
# one name once
mapfile -t pkgs < <(printf '%s\n' "${pkgs[@]}" | awk '!seen[$0]++')

if [ "$mode" = list ]; then echo "${pkgs[*]}"; exit 0; fi

command -v pacman >/dev/null 2>&1 || { echo "this script is for Arch Linux (pacman not found)" >&2; exit 1; }
missing=()
for p in "${pkgs[@]}"; do pacman -Si "$p" >/dev/null 2>&1 || missing+=("$p"); done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "not found in the repositories: ${missing[*]} (run 'pacman -Sy'; if a name changed on Arch, fix this script)" >&2
  exit 1
fi
if [ "$mode" = dry ]; then
  echo "== dry run: pacman would install (already installed ones are skipped)"
  pacman -S --needed --print-format '%n %v' "${pkgs[@]}" 2>/dev/null || true
  exit 0
fi
[ "$(id -u)" -eq 0 ] || { echo "run it as root on the machine (pacman -S)" >&2; exit 1; }
echo "== installing for $role: ${pkgs[*]}"
pacman -S --needed --noconfirm "${pkgs[@]}"
[ "$role" != ci-runner ] || systemctl enable --now docker
echo "== done"
