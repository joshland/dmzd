#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Move a Fedora box from NetworkManager (+ firewalld) to systemd-networkd, with a way back. Run it ON the box, as root, with a console at hand.
#
#   tools/fedora-networkd-takeover.sh                       review: print the plan and the current state, change nothing
#   tools/fedora-networkd-takeover.sh --apply [options]     do it; arms a dead-man rollback timer first
#   tools/fedora-networkd-takeover.sh --confirm             the box came back as wanted: disarm the timer (the change stays)
#   tools/fedora-networkd-takeover.sh --rollback            undo: NetworkManager back, networkd off, files restored
#   options for --apply:
#     --nic NAME        the WAN NIC to configure for DHCP (default: the NIC of the default route; required when there is none)
#     --static          keep the address the NIC has now instead of DHCP: its IPv4 addresses, the default gateway and the DNS servers are
#                       read from the running system and written into the networkd file (for a network without a DHCP server)
#     --dns ADDR        with --static: DNS server to write (repeatable); default: the servers the NIC uses now
#     --minutes N       dead-man timer (default 10): unless --confirm runs within N minutes the rollback runs by itself
#     --new-machine-id  regenerate /etc/machine-id (clones that share one id get the same DHCP client id from networkd)
#     --keep-resolved-off   do not enable systemd-resolved or touch /etc/resolv.conf (default: resolved with the stub link)
#     --no-wait-online  do not enable systemd-networkd-wait-online
#
# Order (the path back exists from the first change on):
#   1. record: addresses, routes, DNS, units, NM profiles, machine-id, to /var/lib/dmz-fedora-takeover/before/
#   2. dnf install systemd-networkd (and systemd-resolved when the box lacks it); nothing is stopped yet
#   3. write /etc/systemd/network/10-fedora-wan.network (DHCP, matched by the NIC name and MAC) while NetworkManager still runs
#   4. cloud-init, when present: network: {config: disabled}, so it never re-renders NM profiles or a networkd file
#   5. arm the dead-man: a timer unit (dmz-fedora-takeover-rollback.timer, absolute time, Persistent: it survives a reboot) that runs --rollback after N minutes
#   6. stop, disable and mask NetworkManager, NetworkManager-wait-online, NetworkManager-dispatcher; stop, disable firewalld
#   7. enable and start systemd-networkd (+ wait-online) and systemd-resolved; /etc/resolv.conf becomes the stub link
#   8. optionally a new machine-id
# The dead-man timer is the point: if the SSH or console session is lost, the box puts NetworkManager back by itself. It is the same idea as the
# takeover rollback of dmzd (R-CLI-52). --confirm disarms it; running --apply twice changes nothing the second time. Not for a box with
# several NICs or VLAN, bond or bridge profiles in NM: those are not converted (review prints them; the script refuses when it sees any).
set -euo pipefail
set -f

STATE=${DMZ_FEDORA_STATE:-/var/lib/dmz-fedora-takeover}
NETD_DIR=/etc/systemd/network
WAN_FILE=10-fedora-wan.network  # not *-dmz-*: dmzd's takeover rollback deletes every *-dmz-*.network
TIMER=dmz-fedora-takeover-rollback
MODE=review
NIC=
MINUTES=10
NEWID=0
STATIC=0
DNS_SERVERS=
RESOLVED=1
WAITONLINE=1
while [ $# -gt 0 ]; do
	case "$1" in
		--apply) MODE=apply ;;
		--confirm) MODE=confirm ;;
		--rollback) MODE=rollback ;;
		--nic) NIC=${2:?--nic needs a value}; shift ;;
		--minutes) MINUTES=${2:?--minutes needs a value}; shift ;;
		--static) STATIC=1 ;;
		--dns) DNS_SERVERS="$DNS_SERVERS ${2:?--dns needs an address}"; shift ;;
		--new-machine-id) NEWID=1 ;;
		--keep-resolved-off) RESOLVED=0 ;;
		--no-wait-online) WAITONLINE=0 ;;
		-h | --help) sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "usage: $0 [--apply [--nic N] [--static [--dns ADDR]...] [--minutes N] [--new-machine-id] [--keep-resolved-off] [--no-wait-online] | --confirm | --rollback]" >&2; exit 2 ;;
	esac
	shift
done
case "$MINUTES" in *[!0-9]* | "") echo "error: --minutes must be a number" >&2; exit 1 ;; esac

die() { echo "error: $*" >&2; exit 1; }
say() { echo "== $*"; }
if [ "$MODE" != review ] && [ "$(id -u)" != 0 ]; then die "run as root"; fi
. "${OS_RELEASE:-/etc/os-release}"
[ "${ID:-}" = fedora ] || die "this is for Fedora (ID=fedora), found '${ID:-?}'"

wan_nic() {
	[ -n "$NIC" ] && { echo "$NIC"; return; }
	ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}'
}
unit_state() { systemctl is-enabled "$1" 2>/dev/null || true; }

record() {
	local d=$STATE/before
	mkdir -p "$d"
	[ -f "$d/done" ] && return 0
	ip -d addr >"$d/ip-addr.txt" 2>&1 || true
	ip -4 route >"$d/ip4-route.txt" 2>&1 || true
	ip -6 route >"$d/ip6-route.txt" 2>&1 || true
	cp -a /etc/resolv.conf "$d/resolv.conf" 2>/dev/null || readlink /etc/resolv.conf >"$d/resolv.conf.link" || true
	resolvectl status >"$d/resolvectl.txt" 2>&1 || true
	nmcli -t connection show >"$d/nm-connections.txt" 2>&1 || true
	nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device >"$d/nm-devices.txt" 2>&1 || true
	cp -a /etc/NetworkManager/system-connections "$d/nm-system-connections" 2>/dev/null || true
	cp -a /etc/machine-id "$d/machine-id" 2>/dev/null || true
	for u in NetworkManager NetworkManager-wait-online NetworkManager-dispatcher firewalld systemd-networkd systemd-networkd-wait-online systemd-resolved; do
		echo "$u $(unit_state $u.service)"
	done >"$d/units.txt"
	touch "$d/done"
}

review() {
	say "state"
	echo "os: ${PRETTY_NAME:-?}; selinux: $(getenforce 2>/dev/null || echo n/a); machine-id: $(cat /etc/machine-id 2>/dev/null)"
	echo "WAN NIC (default route or --nic): $(wan_nic || true)"
	ip -br addr; ip -4 route
	echo "dns: $(readlink -f /etc/resolv.conf 2>/dev/null) ($(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | tr '\n' ' '))"
	for u in NetworkManager NetworkManager-wait-online NetworkManager-dispatcher firewalld systemd-networkd systemd-networkd-wait-online systemd-resolved cloud-init-local; do
		printf '%-34s %-10s %s\n' "$u" "$(unit_state $u.service)" "$(systemctl is-active $u.service 2>/dev/null || true)"
	done
	command -v nmcli >/dev/null && nmcli -t -f NAME,TYPE,DEVICE connection show 2>/dev/null
	{ rpm -q systemd-networkd systemd-resolved cloud-init 2>&1 || true; } | sed "s/^/rpm: /"
	say "plan (--apply)"
	cat <<EOF
 1. record the state to $STATE/before
 2. dnf -y install systemd-networkd$([ "$RESOLVED" = 1 ] && echo " (systemd-resolved if missing)")
 3. write $NETD_DIR/$WAN_FILE: $([ "$STATIC" = 1 ] && echo "the static IPv4 address(es), gateway and DNS the WAN NIC has now" || echo "DHCPv4") on the WAN NIC, nothing else
 4. cloud-init: /etc/cloud/cloud.cfg.d/99-dmz-no-network.cfg (network: {config: disabled}) when cloud-init is installed
 5. arm the dead-man: $TIMER.timer runs "$0 --rollback" after $MINUTES minutes unless --confirm
 6. stop, disable, mask NetworkManager, NetworkManager-wait-online, NetworkManager-dispatcher; stop, disable firewalld
 7. enable and start systemd-networkd$([ "$WAITONLINE" = 1 ] && echo ", systemd-networkd-wait-online")$([ "$RESOLVED" = 1 ] && echo ", systemd-resolved (resolv.conf -> stub-resolv.conf)")
 8. $([ "$NEWID" = 1 ] && echo "new machine-id" || echo "machine-id kept (--new-machine-id changes it)")
EOF
}

check_simple() {
	systemctl is-active --quiet NetworkManager.service && command -v nmcli >/dev/null || return 0
	local odd
	odd=$(nmcli -t -f NAME,TYPE connection show 2>/dev/null | awk -F: '$2 ~ /bridge|bond|vlan|team|wireguard|vpn/ {print $1" ("$2")"}') || odd=
	[ -z "$odd" ] || die "NetworkManager has bridge/bond/vlan/vpn profiles this script does not convert: $odd"
}

mac_of() { cat "/sys/class/net/$1/address"; }

write_network() {
	local nic=$1 mac f=$NETD_DIR/$WAN_FILE
	mac=$(mac_of "$nic")
	mkdir -p "$NETD_DIR"
	if [ "$STATIC" = 1 ]; then
		write_static "$nic" "$mac" >"$f.new"
	else
		cat >"$f.new" <<EOF
# Written by fedora-networkd-takeover.sh: the WAN NIC by DHCP. dmzd's takeover owns /etc/systemd/network after this.
[Match]
Name=$nic
MACAddress=$mac

[Network]
DHCP=ipv4
IPv6AcceptRA=yes

[DHCPv4]
ClientIdentifier=mac
UseDNS=yes
UseDomains=yes
EOF
	fi
	if [ -f "$f" ] && cmp -s "$f" "$f.new"; then rm -f "$f.new"; else mv "$f.new" "$f"; fi
	chmod 644 "$f"
}

# --static: what the NIC has now, read before NetworkManager is stopped. Refuses when there is no global IPv4 address on it.
write_static() {
	local nic=$1 mac=$2 addrs gw dns a
	addrs=$(ip -4 -o addr show dev "$nic" scope global | awk '{print $4}')
	[ -n "$addrs" ] || die "--static: $nic has no global IPv4 address"
	gw=$(ip -4 route show default dev "$nic" | awk '{for(i=1;i<NF;i++) if($i=="via"){print $(i+1); exit}}')
	dns=$DNS_SERVERS
	# the servers the NIC uses now: --dns first, then the per-link servers (resolved, NetworkManager), then a resolv.conf that is not the stub
	[ -n "$dns" ] || dns=$(resolvectl dns "$nic" 2>/dev/null | sed 's/^[^:]*://' | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
	[ -n "$dns" ] || dns=$(nmcli -g IP4.DNS device show "$nic" 2>/dev/null | tr '|' '\n' | grep -E '^[0-9]' || true)
	[ -n "$dns" ] || dns=$(awk '/^nameserver/ && $2 !~ /^127\./ {print $2}' "${RESOLV_CONF:-/etc/resolv.conf}" 2>/dev/null || true)
	[ -n "$dns" ] || echo "warning: --static found no DNS server for $nic; name resolution will not work until one is set (--dns ADDR)" >&2
	cat <<EOF
# Written by fedora-networkd-takeover.sh --static: the address the WAN NIC had under NetworkManager. dmzd's takeover owns /etc/systemd/network after this.
[Match]
Name=$nic
MACAddress=$mac

[Network]
DHCP=no
IPv6AcceptRA=yes
EOF
	for a in $addrs; do echo "Address=$a"; done
	for a in $dns; do echo "DNS=$a"; done
	if [ -n "$gw" ]; then printf '\n[Route]\nGateway=%s\nGatewayOnLink=yes\n' "$gw"; fi
}

# Real unit files, not systemd-run: a transient timer does not survive a reboot, and the reboot is exactly when this change gets tested.
# OnCalendar with an absolute time and Persistent=true fires at boot when the deadline passed while the box was down.
arm_timer() {
	local when self
	self=$(readlink -f "$0")
	when=$(date -d "+${MINUTES} minutes" '+%Y-%m-%d %H:%M:%S')
	printf '[Unit]\nDescription=dmz fedora takeover dead-man rollback\n\n[Service]\nType=oneshot\nExecStart=%s --rollback\n' "$self" \
		>"/etc/systemd/system/$TIMER.service"
	printf '[Unit]\nDescription=dmz fedora takeover dead-man timer\n\n[Timer]\nOnCalendar=%s\nPersistent=true\nAccuracySec=1s\n\n[Install]\nWantedBy=timers.target\n' "$when" \
		>"/etc/systemd/system/$TIMER.timer"
	systemctl daemon-reload
	systemctl enable --now "$TIMER.timer" >/dev/null 2>&1
	echo "dead-man armed: rollback at $when ($MINUTES minutes) unless: $self --confirm"
}

disarm_timer() {
	systemctl disable --now "$TIMER.timer" 2>/dev/null || true
	rm -f "/etc/systemd/system/$TIMER.timer" "/etc/systemd/system/$TIMER.service"
	systemctl daemon-reload
}

apply() {
	check_simple
	local nic
	nic=$(wan_nic)
	[ -n "$nic" ] && [ -d "/sys/class/net/$nic" ] || die "no WAN NIC found (no default route); give --nic NAME"
	say "1 record"; record
	say "2 packages"
	local pk=(systemd-networkd)
	[ "$RESOLVED" = 1 ] && ! rpm -q systemd-resolved >/dev/null 2>&1 && pk+=(systemd-resolved)
	rpm -q "${pk[@]}" >/dev/null 2>&1 || dnf -y install "${pk[@]}"
	[ -x /usr/lib/systemd/systemd-networkd ] || die "systemd-networkd is not installed after dnf"
	say "3 network file for $nic"; write_network "$nic"
	if [ -d /etc/cloud ] || rpm -q cloud-init >/dev/null 2>&1; then
		say "4 cloud-init: no network rendering"
		mkdir -p /etc/cloud/cloud.cfg.d
		printf 'network: {config: disabled}\n' >/etc/cloud/cloud.cfg.d/99-dmz-no-network.cfg
	fi
	say "5 dead-man"; arm_timer
	say "6 NetworkManager and firewalld off"
	systemctl disable --now NetworkManager-wait-online.service NetworkManager-dispatcher.service 2>/dev/null || true
	# the way back to the operator is the WAN NIC: everything networkd needs is in place before NM stops, and networkd starts right after it
	say "7 networkd, resolved (NetworkManager stops, networkd starts at once)"
	systemctl enable systemd-networkd.service
	[ "$WAITONLINE" = 1 ] && systemctl enable systemd-networkd-wait-online.service
	if [ "$RESOLVED" = 1 ]; then
		systemctl enable systemd-resolved.service
		systemctl start systemd-resolved.service
		ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
	fi
	systemctl stop NetworkManager.service
	systemctl disable NetworkManager.service
	systemctl mask NetworkManager.service NetworkManager-wait-online.service NetworkManager-dispatcher.service
	systemctl disable --now firewalld.service 2>/dev/null || true
	systemctl start systemd-networkd.service
	networkctl reconfigure "$nic" 2>/dev/null || true
	if [ "$NEWID" = 1 ]; then
		say "8 machine-id"
		rm -f /etc/machine-id
		systemd-machine-id-setup
		rm -f /var/lib/systemd/network/dhcp-client-identifier 2>/dev/null || true
		touch "$STATE/new-machine-id"
		echo "machine-id is now $(cat /etc/machine-id); a reboot makes every unit see it (journald keeps the old one until then)"
	fi
	say "result"
	for i in 1 2 3 4 5 6 7 8 9 10; do ip -4 -br addr show dev "$nic" | grep -q 'UP.*[0-9]/' && break; sleep 1; done
	networkctl status "$nic" --no-pager 2>/dev/null | sed -n 1,14p || true
	ip -4 route
	echo
	echo "If this session still works and the address is right: $(readlink -f "$0") --confirm   (within $MINUTES minutes)"
}

confirm() {
	disarm_timer
	touch "$STATE/confirmed"
	say "confirmed: dead-man disarmed; NetworkManager stays masked. Undo later with --rollback."
}

rollback() {
	say "rollback"
	local d=$STATE/before
	# the dead-man timer may be the caller: its unit files go, the running service finishes
	disarm_timer
	systemctl unmask NetworkManager.service NetworkManager-wait-online.service NetworkManager-dispatcher.service 2>/dev/null || true
	systemctl enable NetworkManager.service NetworkManager-wait-online.service NetworkManager-dispatcher.service 2>/dev/null || true
	# networkd has socket units that start it again (varlink, resolve-hook): all of them go
	systemctl disable --now systemd-networkd-wait-online.service systemd-networkd.service systemd-networkd.socket systemd-networkd-varlink.socket \
		systemd-networkd-varlink-metrics.socket systemd-networkd-resolve-hook.socket 2>/dev/null || true
	rm -f "$NETD_DIR/$WAN_FILE" /etc/cloud/cloud.cfg.d/99-dmz-no-network.cfg
	if [ -f "$d/units.txt" ]; then
		grep -q '^systemd-resolved enabled' "$d/units.txt" || systemctl disable --now systemd-resolved.service 2>/dev/null || true
		grep -q '^firewalld enabled' "$d/units.txt" && systemctl enable firewalld.service 2>/dev/null || true
	fi
	if [ -f "$d/resolv.conf.link" ]; then
		ln -sf "$(cat "$d/resolv.conf.link")" /etc/resolv.conf
	elif [ -L /etc/resolv.conf ] && [ -f "$d/resolv.conf" ]; then
		rm -f /etc/resolv.conf; cp -a "$d/resolv.conf" /etc/resolv.conf
	fi
	systemctl start NetworkManager.service
	grep -q '^firewalld enabled' "$d/units.txt" 2>/dev/null && systemctl start firewalld.service 2>/dev/null || true
	[ -f "$d/machine-id" ] && [ -f "$STATE/new-machine-id" ] && cp -a "$d/machine-id" /etc/machine-id || true
	rm -f "$STATE/new-machine-id"; touch "$STATE/rolled-back"
	ip -br addr
}

case "$MODE" in
	review) review ;;
	apply) [ -f "$STATE/rolled-back" ] && rm -f "$STATE/rolled-back" "$STATE/confirmed" "$STATE/before/done"; apply ;;
	confirm) confirm ;;
	rollback) rollback ;;
esac
