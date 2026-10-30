#!/bin/sh
# Prepare a rig node (Arch Linux): install the tools the tests need and switch Docker off for good.
# Run as root by the rig-provision workflow.
#
#   provision.sh            install what is missing; no database sync, no upgrades
#   provision.sh --sync     pacman -Syu first (upgrades the whole system: the kernel changes,
#                           and /usr/lib/modules/<running kernel> disappears until the next reboot)
#
# Why no sync by default: `pacman -Sy <pkg>` is a partial upgrade (unsupported), and a full
# upgrade swaps the kernel under a running node, after which modprobe of nf_*/wireguard fails.
# If a package 404s because the local database is stale, rerun with --sync and plan a reboot.
set -eu

# role -> packages (Arch names). Binaries each provides are checked at the end.
NET="iproute2 iputils nftables ethtool conntrack-tools wireguard-tools"
CAPTURE="tcpdump wireshark-cli tcpreplay python-scapy"
PROBE="nmap bind openbsd-netcat socat hping mtr traceroute iperf3 curl"
SUPPORT="kea git jq strace lsof python python-yaml ansible-core"
PKGS="$NET $CAPTURE $PROBE $SUPPORT"

# command -> package, for the closing check
CHECK="ip:iproute2 ping:iputils arping:iputils nft:nftables ethtool:ethtool conntrack:conntrack-tools
 conntrackd:conntrack-tools wg:wireguard-tools tcpdump:tcpdump tshark:wireshark-cli tcpreplay:tcpreplay
 nmap:nmap ncat:nmap nping:nmap dig:bind nc:openbsd-netcat socat:socat hping3:hping mtr:mtr
 traceroute:traceroute iperf3:iperf3 curl:curl git:git jq:jq strace:strace python3:python
 kea-dhcp4:kea ansible-playbook:ansible-core ss:iproute2 bridge:iproute2 tc:iproute2"

if [ "$(id -u)" -ne 0 ]; then echo "provision: must run as root" >&2; exit 2; fi
command -v pacman >/dev/null || { echo "provision: pacman not found (Arch Linux only)" >&2; exit 2; }

if [ "${1:-}" = "--sync" ]; then
    echo "== pacman -Syu"
    pacman -Syu --noconfirm
fi

echo "== installing (only what is missing)"
# shellcheck disable=SC2086
if ! pacman -S --needed --noconfirm $PKGS 2>&1 | tee /tmp/provision-pacman.$$; then :; fi
if [ "$(pacman -Q $PKGS 2>/dev/null | wc -l)" -ne "$(echo $PKGS | wc -w)" ]; then
    if grep -q "target not found" /tmp/provision-pacman.$$; then
        echo "provision: a package name is wrong for this repo (see 'target not found' above)." >&2
    else
        echo "provision: pacman failed. A stale package database (404s) is the usual cause; rerun with --sync." >&2
    fi
    rm -f /tmp/provision-pacman.$$
    exit 1
fi
rm -f /tmp/provision-pacman.$$

# Docker would load its own iptables rules (FORWARD policy DROP, DOCKER-* chains, NAT) next to the
# firewall under test and change what it forwards. The runners are host-mode services, so nothing here
# needs Docker: stop it, mask it so nothing restarts it, and remove what it left in the kernel.
echo "== runner unit (provision $(date -u +%H:%M:%SZ), runner $(systemctl show forgejo-runner -p ExecMainStartTimestamp --value))"
RUNNER_UNIT=forgejo-runner.service
systemctl cat "$RUNNER_UNIT" 2>&1 | sed 's/^/  /'
deps=$(systemctl show "$RUNNER_UNIT" -p Requires -p BindsTo -p Wants -p PartOf -p Requisite -p After 2>/dev/null | tr '\n' ' ')
echo "  deps: $deps"
echo "== docker off"
if echo "$deps" | grep -Eqi 'docker|containerd'; then
    # The runner unit (written by the runner formula) says Requires=docker.service, so stopping docker
    # stops the runner and kills this job. A drop-in clears that one requirement; a reload makes it
    # live without restarting the runner. It outlives the formula rewriting the main unit file.
    echo "runner unit requires docker: adding a drop-in that removes the requirement"
    install -d -m 0755 "/etc/systemd/system/${RUNNER_UNIT}.d"
    printf '%s\n' '# rig: the runner is host-mode and must not depend on docker (docker is switched off on the rig)' \
        '[Unit]' 'Requires=' 'After=network-online.target' > "/etc/systemd/system/${RUNNER_UNIT}.d/10-rig-no-docker.conf"
    systemctl daemon-reload
    deps=$(systemctl show "$RUNNER_UNIT" -p Requires -p BindsTo -p Wants -p PartOf -p Requisite 2>/dev/null | tr '\n' ' ')
    echo "  deps now: $deps"
fi
if echo "$deps" | grep -Eqi 'docker|containerd'; then
    # Stopping docker would stop the runner that is executing this very job (seen on cli1/cli2/cliw:
    # the job was killed the moment docker.service stopped). Leave docker alone and say why.
    echo "SKIPPED: $RUNNER_UNIT depends on docker/containerd (see deps above). Remove that dependency from the unit, then rerun." >&2
    docker_skipped=1
else
    docker_skipped=0
fi
for u in docker.socket docker.service containerd.service; do
    [ "$docker_skipped" -eq 1 ] && break
    systemctl stop "$u" 2>/dev/null || true
    systemctl disable "$u" 2>/dev/null || true
    systemctl mask "$u" 2>/dev/null || true
done
if ip link show docker0 >/dev/null 2>&1; then ip link set docker0 down 2>/dev/null || true; ip link delete docker0 2>/dev/null || true; fi
for ft in "ip filter" "ip nat" "ip6 filter" "ip6 nat"; do
    # shellcheck disable=SC2086
    if nft list table $ft 2>/dev/null | grep -qi docker; then
        echo "removing docker's nft table: $ft"
        nft delete table $ft
    fi
done
docker_bad=0
for u in docker.service docker.socket containerd.service; do
    if [ "$(systemctl is-active "$u" 2>/dev/null)" = "active" ]; then echo "STILL ACTIVE $u"; docker_bad=1; fi
done
ip link show docker0 >/dev/null 2>&1 && { echo "STILL PRESENT docker0"; docker_bad=1; }
nft list ruleset 2>/dev/null | grep -qi docker && { echo "STILL PRESENT docker rules in nft"; docker_bad=1; }
[ "$docker_bad" -eq 0 ] && echo "docker: off, masked, rules gone"

echo "== check"
missing=0
for pair in $CHECK; do
    cmd=${pair%%:*}; pkg=${pair#*:}
    if p=$(command -v "$cmd"); then
        printf 'ok      %-18s %s\n' "$cmd" "$p"
    else
        printf 'MISSING %-18s (package %s)\n' "$cmd" "$pkg"
        missing=$((missing + 1))
    fi
done
echo "== kernel: running $(uname -r); installed modules: $(ls /usr/lib/modules | tr '\n' ' ')"
[ -d "/usr/lib/modules/$(uname -r)" ] || echo "WARNING: modules for the running kernel are gone; reboot before testing"
[ "$docker_bad" -eq 0 ] || { echo "provision: docker is not fully off" >&2; exit 1; }
[ "$missing" -eq 0 ] || { echo "provision: $missing tool(s) missing" >&2; exit 1; }
echo "provision: ok"
