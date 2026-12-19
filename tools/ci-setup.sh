#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The package requirements of the CI and rig machines, in one place (dev-setup.sh is for a developer's machine). Run it ON the machine, as root.
#
#   tools/ci-setup.sh [--role ROLE | --host NAME] [--docker] [--list] [--dry-run]
#
#   With no option the role is inferred from this machine's host name (owner, 2026-11-17: the machines are rig<N>-<role>, and so are their runner labels): rig1-hosta, rig1-hostb,
#   rig2-host, rig-sa-a, rig-sa-b, rig1b-hosta, rig1b-hostb are rig-dut; rig1-cli, rig1-cli2, rig2-cli, rig1-isp, rig2-isp, rig-sa-cli, rig-sa-isp, rig1b-cli, rig1b-isp are rig-client;
#   rig-deb-a, rig-deb-b are rig-dut and rig-deb-cli, rig-deb-isp rig-client (Debian 13, Q-PKG-9: apt and the Debian names, below);
#   git-ci-* are ci-runner. The old names (hosta, dmz-testhosta ...) are accepted and mapped to the new ones.
#   What you supply wins, in this order: --role, the environment variable DMZD_CI_ROLE, --host NAME (the name to infer from instead of this machine's), then the
#   machine's own name. A name that maps to no role is refused: say --role.
#
#   --role rig-dut      a rig firewall (hosta, hostb, hostc, sa-a, sa-b, hosta-2, hostb-2): what dmzd's apply installs on demand (bird chrony conntrack-tools
#                       dhcpcd dnsdist ethtool iproute2 kea keepalived knot-resolver nftables radvd wireguard-tools) installed beforehand, so an apply does not
#                       wait for pacman, plus python for the suites and tcpdump, iperf3 and the DNS tools the checks call
#   --role rig-client   a rig client or the "internet" (cli1, cli2, cliw, clic, sa-cli, sa-isp, cli1-2, cliw-2): the load and probe tools (iperf3, hping for the
#                       SYN and fragment floods, nmap's nping, dig, tcpdump), the fixtures (bird for the BGP core, dhcp-helper for the relay test)
#   --role ci-runner    a Forgejo runner host: git. Docker only with --docker, and only on the docker CI node (the job containers bring the toolchain:
#                       packaging/ci/prepare-ci-node.sh). Docker is never part of a rig role, and --docker is refused on a rig node (owner, 2026-11-17: no
#                       docker unless it is really needed)
#   --list              print the packages of the role and stop (changes nothing, needs no root)
#   --dry-run           check that every package exists in the repositories and show what pacman (or apt-get) would install
#   On Debian (rig-deb) the lists are mapped to Debian's names and installed with apt-get; the daemons a package enables are disabled again, as on Arch
#
# The rig probe (.forgejo/workflows/rig-1b-probe.yml) judges a new node against the rig-dut list. Add a package here when a phase needs a tool, and nowhere else.
set -eu

common=(git curl python python-yaml iproute2 nftables tcpdump chrony conntrack-tools)
rig_dut=(bird dhcpcd dnsdist ethtool kea keepalived knot-resolver radvd wireguard-tools iperf3 bind)
rig_client=(iperf3 hping nmap bind bird dhcp-helper wireguard-tools)
ci_runner=(git)
docker_pkgs=(docker)   # only with --docker, only on the docker CI node: rig nodes run host-mode jobs and never get it

role="" mode=install host="" with_docker=0
while [ $# -gt 0 ]; do
  case "$1" in
    --role) role="${2:?--role needs rig-dut, rig-client or ci-runner}"; shift 2;;
    --host) host="${2:?--host needs a node name}"; shift 2;;
    --docker) with_docker=1; shift;;
    --list) mode=list; shift;;
    --dry-run) mode=dry; shift;;
    -h|--help) sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2;;
  esac
done

# the machine's short name without the dmz-test / dmz- prefix (DMZD_CI_HOSTNAME replaces the machine's name, for the tests)
machine_name() {
  local h="${DMZD_CI_HOSTNAME:-}"
  if [ -z "$h" ] && command -v hostname >/dev/null 2>&1; then h="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"; fi
  [ -n "$h" ] || h="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
  h="${h%%.*}"
  case "$h" in dmz-test-*) h="${h#dmz-test-}" ;; dmz-test*) h="${h#dmz-test}" ;; dmz-*) h="${h#dmz-}" ;; esac
  echo "$h"
}
rig_name() {   # any name of a rig host (the new rigN-<role> name, the short label, or the old dmz-test.../dmz-... name) to the new host name = the runner label = Loki's host label
  case "$1" in
    hosta|dmz-testhosta) echo rig1-hosta ;;
    hostb|dmz-testhostb) echo rig1-hostb ;;
    hostc|dmz-testhostc) echo rig2-host ;;
    cli1|dmz-cli1) echo rig1-cli ;;
    cli3) echo rig1-cli2 ;;
    cli2|dmz-cli2) echo rig2-cli ;;
    cliw|dmz-cliw) echo rig1-isp ;;
    clic|dmz-clic) echo rig2-isp ;;
    sa-a|dmz-sa-a) echo rig-sa-a ;;
    sa-b|dmz-sa-b) echo rig-sa-b ;;
    sa-cli|dmz-sa-cli) echo rig-sa-cli ;;
    sa-isp|dmz-sa-isp) echo rig-sa-isp ;;
    sa-isp2|dmz-sa-isp2) echo rig-sa-isp2 ;;
    hosta-2|dmz-testhosta-2) echo rig1b-hosta ;;
    hostb-2|dmz-testhostb-2) echo rig1b-hostb ;;
    cli1-2|dmz-cli1-2) echo rig1b-cli ;;
    cliw-2|dmz-cliw-2) echo rig1b-isp ;;
    fed-1a|rig-fed-1a) echo rig-fedora-1a ;;
    fed-1b|rig-fed-1b) echo rig-fedora-1b ;;
    fed-cli|rig-fed-cli) echo rig-fedora-cli ;;
    fed-isp|rig-fed-isp) echo rig-fedora-isp ;;
    deb-a) echo rig-deb-a ;;
    deb-b) echo rig-deb-b ;;
    deb-cli) echo rig-deb-cli ;;
    deb-isp) echo rig-deb-isp ;;
    *) echo "$1" ;;
  esac
}
role_of() {
  set -- "$(rig_name "$1")"
  case "$1" in
    *-hosta|*-hostb|rig2-host|rig-sa-a|rig-sa-b|rig-fedora-1a|rig-fedora-1b|rig-deb-a|rig-deb-b) echo rig-dut ;;
    *-cli|*-cli[0-9]|*-isp|*-isp[0-9]) echo rig-client ;;
    git-ci-*|forgejo-runner*) echo ci-runner ;;
    *) echo "" ;;
  esac
}
if [ -n "$role" ]; then
  echo "ci-setup: role $role (from --role)" >&2
elif [ -n "${DMZD_CI_ROLE:-}" ]; then
  role="$DMZD_CI_ROLE"
  echo "ci-setup: role $role (from DMZD_CI_ROLE)" >&2
else
  name="${host:-$(machine_name)}"
  role="$(role_of "$name")"
  [ -n "$role" ] || { echo "ci-setup: cannot infer a role from the host name '$name': say --role rig-dut|rig-client|ci-runner" >&2; exit 2; }
  echo "ci-setup: role $role (from the host name $name)" >&2
fi

if [ "$with_docker" = 1 ]; then
  [ "$role" = ci-runner ] || { echo "ci-setup: --docker is only for the docker CI node (--role ci-runner); the $role role never gets docker" >&2; exit 2; }
  case "$(role_of "${host:-$(machine_name)}")" in
    rig-dut|rig-client) echo "ci-setup: '${host:-$(machine_name)}' is a rig node: rig nodes run host-mode jobs and never get docker" >&2; exit 2;;
  esac
fi

case "$role" in
  rig-dut) pkgs=("${common[@]}" "${rig_dut[@]}");;
  rig-client) pkgs=("${common[@]}" "${rig_client[@]}");;
  ci-runner) pkgs=("${ci_runner[@]}"); [ "$with_docker" = 0 ] || pkgs+=("${docker_pkgs[@]}");;
  *) echo "usage: $0 [--role rig-dut|rig-client|ci-runner | --host NAME] [--list|--dry-run]" >&2; exit 2;;
esac
# one name once
mapfile -t pkgs < <(printf '%s\n' "${pkgs[@]}" | awk '!seen[$0]++')

# Debian (rig-deb, Q-PKG-9): the same roles in Debian's names. DMZD_CI_OS=debian|arch replaces /etc/os-release (the tests).
os_family() {
  local id="${DMZD_CI_OS:-}"
  [ -n "$id" ] || id="$( (. /etc/os-release 2>/dev/null; echo "${ID:-} ${ID_LIKE:-}") || true)"
  case " $id " in *" debian "*|*" ubuntu "*) echo debian ;; *) echo arch ;; esac
}
deb_names() {   # the Arch names of the lists to Debian 13's; knot-resolver is left out: Debian 13 has 5.7, not 6 (Q-PKG-9 2)
  local p
  for p in "$@"; do
    case "$p" in
      python) echo python3 ;;
      python-yaml) echo python3-yaml ;;
      conntrack-tools) echo conntrack; echo conntrackd ;;
      bird) echo bird2 ;;
      dhcpcd) echo dhcpcd-base ;;
      kea) echo kea-dhcp4-server ;;
      knot-resolver) ;;
      bind) echo bind9-dnsutils ;;
      hping) echo hping3 ;;
      docker) echo docker.io ;;
      *) echo "$p" ;;
    esac
  done
}
family="$(os_family)"
[ "$family" = arch ] || mapfile -t pkgs < <(deb_names "${pkgs[@]}" | awk '!seen[$0]++')

if [ "$mode" = list ]; then echo "${pkgs[*]}"; exit 0; fi

if [ "$family" = debian ]; then
  command -v apt-get >/dev/null 2>&1 || { echo "ci-setup: Debian without apt-get?" >&2; exit 1; }
  [ "$(id -u)" -eq 0 ] || [ "$mode" = dry ] || { echo "run it as root on the machine (apt-get install)" >&2; exit 1; }
  [ "$(id -u)" -ne 0 ] || apt-get update -q
  missing=()
  for p in "${pkgs[@]}"; do apt-cache show "$p" >/dev/null 2>&1 || missing+=("$p"); done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "not found in the repositories: ${missing[*]} (run 'apt-get update'; if a name differs on Debian, fix deb_names in this script)" >&2
    exit 1
  fi
  if [ "$mode" = dry ]; then
    echo "== dry run: apt-get would install"
    apt-get install -s --no-install-recommends "${pkgs[@]}" 2>/dev/null | sed -n 's/^Inst //p' || true
    exit 0
  fi
  # Debian starts and enables a daemon when its package is installed; on Arch nothing runs until dmzd's apply (or a test) starts it. Keep the
  # Arch behaviour: no start during the install (policy-rc.d), and every daemon unit that was not enabled before is disabled again afterwards.
  daemons=(kea-dhcp4-server dnsdist keepalived radvd bird conntrackd dhcp-helper dhcpcd docker)
  before=()
  for u in "${daemons[@]}"; do systemctl is-enabled --quiet "$u" 2>/dev/null && before+=("$u"); done
  echo "== installing for $role: ${pkgs[*]}"
  prc=/usr/sbin/policy-rc.d; had_prc=0; [ -e "$prc" ] && had_prc=1
  [ "$had_prc" = 1 ] || { printf '#!/bin/sh\nexit 101\n' >"$prc"; chmod 755 "$prc"; }
  rc=0
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${pkgs[@]}" || rc=$?
  [ "$had_prc" = 1 ] || rm -f "$prc"
  [ "$rc" = 0 ] || exit "$rc"
  for u in "${daemons[@]}"; do
    case " ${before[*]-} " in *" $u "*) continue ;; esac
    if systemctl is-enabled --quiet "$u" 2>/dev/null; then systemctl disable --now "$u" >/dev/null 2>&1 && echo "disabled $u (installed enabled; dmzd starts what it needs)"; fi
  done
  [ "$with_docker" = 0 ] || systemctl enable --now docker
  echo "== done"
  exit 0
fi

command -v pacman >/dev/null 2>&1 || { echo "this script is for Arch Linux and Debian (pacman not found)" >&2; exit 1; }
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
[ "$with_docker" = 0 ] || systemctl enable --now docker
echo "== done"
