#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The local IPsec bed with dmzd's own output (R-IPSEC-20, the tier below the rigs; R-IPSEC-5, R-IPSEC-6): two firewalls (network namespaces fa and fb), each with a
# charon in the firewall's namespace and a site namespace (sa, sb) created by dmz-vpn from the state dmzd renders. The configuration of each side is rendered by
# `dmzd render` (swanctl.conf, the namespace state); nothing is hand-written but the two gateway.yml files and the pre-shared key. The XFRM interface is
# created where charon runs, moved into the site namespace by dmz-vpn, and the tunnel carries a ping between the two sites.
#
# Run as `DMZD=... DMZ_VPN=... unshare -Urnm tests/ipsec/bed-dmzd.sh` (tests/test_ipsec_bed.py builds the two binaries and does). Exits 77 (skip) when it cannot run, 1 on a failed check.
set -u
CHARON=${CHARON:-/usr/lib/strongswan/charon}
[ -x "$CHARON" ] && command -v swanctl >/dev/null && [ -x "${DMZD:-}" ] && [ -x "${DMZ_VPN:-}" ] || { echo "SKIP strongswan or the dmzd binaries are missing"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
W=$(mktemp -d); trap 'kill $(cat "$W"/*/charon.pid 2>/dev/null) 2>/dev/null; pkill -9 -x charon 2>/dev/null; rm -rf "$W"' EXIT
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

ip netns add fa && ip netns add fb || { echo "SKIP no network namespaces"; exit 77; }
ip link add va type veth peer name vb
ip link set va netns fa; ip link set vb netns fb
ip -n fa addr add 192.0.2.1/24 dev va; ip -n fb addr add 192.0.2.2/24 dev vb
for n in fa fb; do ip -n $n link set lo up; done
ip -n fa link set va up; ip -n fb link set vb up
ip -n fa link add probe type xfrm dev va if_id 99 2>/dev/null || { echo "SKIP kernel has no xfrm_interface"; exit 77; }
ip -n fa link del probe

# one gateway.yml per firewall: the tunnel `bed` in the namespace s<x>, the pre-shared key a file under /etc/dmz/ipsec (the path is only a name here: the bed puts the key in itself)
cfg() { # side wanaddr peer localnet peernet localid remoteid initiate
  mkdir -p "$W/$1"
  cat > "$W/$1/gateway.yml" <<C
schema_version: 2
hostname: fw-$1
wan: {match: {mac: "aa:bb:cc:dd:ee:0$1"}, name: wan0, mode: gateway, address: $2/24, gateway: 192.0.2.254, dns: [9.9.9.9]}
lan: {match: {mac: "aa:bb:cc:dd:ff:0$1"}, name: lan0, mode: flat, address: 10.$([ $1 = a ] && echo 1 || echo 2).0.254/24, domain: lan.example.net, dhcp: {enabled: false}, dns: {enabled: false}}
firewall: {lan_to_wan: allow, wan_to_local: [icmp], lan_to_local: [ssh, icmp]}
ipsec:
  tunnels:
    - name: bed
      namespace: s$1
      peer: $3
      local_id: $6
      remote_id: $7
      auth: {psk_file: /etc/dmz/ipsec/bed.psk}
      local_networks: [$4]
      peer_networks: [$5]
      inbound: {default: allow}
      unique: replace
      initiate: $8
C
}
# R-IPSEC-26: a initiates, b answers; R-IPSEC-27: both replace a duplicate
cfg a 192.0.2.1 192.0.2.2 10.1.0.0/24 10.2.0.0/24 fw-a.bed fw-b.bed true
cfg b 192.0.2.2 192.0.2.1 10.2.0.0/24 10.1.0.0/24 fw-b.bed fw-a.bed false
for x in a b; do
  "$DMZD" render --config "$W/$x/gateway.yml" --out "$W/$x/r" >"$W/$x/render.log" 2>&1 || { echo "FAIL render $x: $(cat "$W/$x/render.log")"; exit 1; }
done
check "dmzd renders swanctl.conf, the secrets file and the namespace state" bash -c "ls $W/a/r/etc__swanctl__swanctl.conf $W/a/r/etc__swanctl__conf.d__dmzd-secrets.conf $W/a/r/etc__dmz__vpn__sa.json >/dev/null"

for x in a b; do
  # the rendered files, placed as the apply would: the secret token replaced by the key, the nft path and the state dir moved under the bed
  mkdir -p "$W/$x/swanctl/conf.d" "$W/$x/vpn"
  cp "$W/$x/r/etc__swanctl__swanctl.conf" "$W/$x/swanctl/swanctl.conf"
  sed 's#@@SECRET:[^@]*@@#"bedsecret0123456789abcdef"#' "$W/$x/r/etc__swanctl__conf.d__dmzd-secrets.conf" > "$W/$x/swanctl/conf.d/dmzd-secrets.conf"
  cp "$W/$x/r/etc__dmz__vpn__s$x.nft" "$W/$x/vpn/s$x.nft"
  sed "s#/etc/dmz/vpn/#$W/$x/vpn/#" "$W/$x/r/etc__dmz__vpn__s$x.json" > "$W/$x/vpn/s$x.json"
  cat > "$W/$x/strongswan.conf" <<C
charon {
  load_modular = yes
  piddir = $W/$x
  plugins { include /etc/strongswan.d/charon/*.conf }
}
charon { plugins { vici { socket = unix://$W/$x/vici } } }
$(cat "$W/$x/r/etc__strongswan.d__zz-dmzd.conf")
# the bed only: short retransmission sequences (0.3 + 0.45 + 0.68 s), so "several sequences" takes seconds (report-124)
charon { retransmit_timeout = 0.3
  retransmit_base = 1.5
  retransmit_tries = 2 }
C
done
check "a initiates and never gives up, b answers (R-IPSEC-26, R-IPSEC-28)" bash -c "grep -q 'keyingtries = 0' $W/a/r/etc__swanctl__swanctl.conf && grep -q 'start_action = trap' $W/b/r/etc__swanctl__swanctl.conf && ! grep -q keyingtries $W/b/r/etc__swanctl__swanctl.conf"
check "both ends replace a duplicate IKE SA (R-IPSEC-27)" bash -c "grep -q 'unique = replace' $W/a/r/etc__swanctl__swanctl.conf && grep -q 'unique = replace' $W/b/r/etc__swanctl__swanctl.conf"
check "the rendered swanctl.conf has no secret" bash -c "! grep -q bedsecret $W/a/swanctl/swanctl.conf $W/b/r/etc__swanctl__swanctl.conf"

# the lifecycle (R-IPSEC-6): namespace and XFRM interface first, charon second
for x in a b; do
  nsenter --net=/run/netns/f$x "$DMZ_VPN" --state-dir "$W/$x/vpn" up s$x >"$W/$x/vpn.log" 2>&1 || { echo "FAIL dmz-vpn up s$x"; cat "$W/$x/vpn.log"; fail=1; }
done
check "the XFRM interface is in the site namespace, not in the firewall's (R-IPSEC-6)" bash -c "ip -n sa -o link show bed && ip -n sb -o link show bed && ! ip -n fa -o link show bed && ! ip -n fb -o link show bed"
check "dmz-vpn up is idempotent" nsenter --net=/run/netns/fa "$DMZ_VPN" --state-dir "$W/a/vpn" up sa

for x in a b; do
  STRONGSWAN_CONF=$W/$x/strongswan.conf ip netns exec f$x unshare -m bash -c 'mount -t tmpfs t /run; exec '"$CHARON" >"$W/$x/log" 2>&1 &
done
for i in $(seq 60); do [ -S "$W/a/vici" ] && [ -S "$W/b/vici" ] && break; sleep 0.25; done
sw() { local n=$1; shift; swanctl "$@" --uri "unix://$W/$n/vici"; }
for x in b a; do   # the answering end first, as on a site that is up; the race the other way round is the block "a start that failed for good" below
  # the swanctl.conf names its secrets file relative to itself
  sw $x --load-all --file "$W/$x/swanctl/swanctl.conf" >"$W/$x/load.log" 2>&1 || { echo "FAIL load-all $x"; cat "$W/$x/load.log"; fail=1; }
done
up() { sw a --list-sas 2>/dev/null | grep -q 'ESTABLISHED' && sw a --list-sas 2>/dev/null | grep -q 'INSTALLED'; }
for i in $(seq 40); do up && break; sleep 0.5; done   # start_action = start: charon initiates on load (R-IPSEC-5)
check "the tunnel comes up by itself (start_action)" up
nsas() { sw $1 --list-sas 2>/dev/null | grep -c 'ESTABLISHED'; }
check "one IKE SA: b answers and does not start its own (R-IPSEC-26)" bash -c "[ \$(swanctl --list-sas --uri unix://$W/b/vici 2>/dev/null | grep -c ESTABLISHED) -eq 1 ]"

ip -n sa addr add 10.1.0.1/32 dev lo; ip -n sb addr add 10.2.0.1/32 dev lo
check "ping from site a to site b through the tunnel" ip netns exec sa ping -c2 -W2 -I 10.1.0.1 10.2.0.1
check "the SA carries the traffic (ESP byte counter above zero)" bash -c "ip -n fa -s xfrm state | grep -Eq '[1-9][0-9]*\(bytes\)'"
check "the SA is in the firewall's namespace, the decrypted traffic in the site's" bash -c "ip -n fa xfrm state | grep -q 'proto esp' && ! ip -n sa xfrm state | grep -q 'proto esp'"

# the rig's path (report-121, R-IPSEC-25): a host on firewall a's LAN (the tunnel's local network, so in dmzd's lan_nets) reaches site b through the transit
# link and the tunnel, with dmzd's own main ruleset loaded in the firewall. Before R-IPSEC-25 the R-NAT-8 guard dropped the plaintext the XFRM interface hands
# to the firewall's postrouting (the WAN is its output device), and nothing crossed.
ip -n fa link add lan0 type dummy; ip -n fa addr add 10.1.0.254/24 dev lan0; ip -n fa link set lan0 up
ip -n fa link set va down; ip -n fa link set va name wan0; ip -n fa link set wan0 up
HOST_IP=$(sed -n 's/.*"host_ip": "\([^"]*\)".*/\1/p' "$W/a/vpn/sa.json"); NS_IP=$(sed -n 's/.*"ns_ip": "\([^"]*\)".*/\1/p' "$W/a/vpn/sa.json")
ip -n fa addr add "$HOST_IP/30" dev vh-sa; ip -n fa link set vh-sa up     # the host end is networkd's on a firewall (host_config networkd)
ip -n fa route add 10.2.0.0/24 via "$NS_IP"
ip netns exec fa sysctl -qw net.ipv4.ip_forward=1
check "dmzd's main ruleset loads in firewall a" ip netns exec fa nft -f "$W/a/r/etc__dmz__nftables.nft"
check "a host on a's LAN reaches site b through the transit link and the tunnel, dmzd's ruleset loaded (R-IPSEC-25)" ip netns exec fa ping -c2 -W2 -I 10.1.0.254 10.2.0.1
check "the R-NAT-8 guard counted nothing (the plaintext before the encryption is not a leak)" bash -c "ip netns exec fa nft list counter inet dmz nat_leak | grep -q 'packets 0 '"

# report-124, R-IPSEC-28: the peer is away for several retransmission sequences. b drops IKE and closes the tunnel (a's close_action starts it again at once,
# into the drop); after about 4 sequences b lets IKE through. With keyingtries = 1 a gave up after the first sequence and the tunnel stayed down.
ip netns exec fb nft -f - <<'N'
table inet bed {
  chain in {
    type filter hook input priority -10; policy accept;
    udp dport { 500, 4500 } drop
  }
}
N
sw b --terminate --ike bed --timeout 2 >/dev/null 2>&1
for i in $(seq 20); do up || break; sleep 0.25; done
check "the tunnel is down while b drops IKE" bash -c "! swanctl --list-sas --uri unix://$W/a/vici 2>/dev/null | grep -q ESTABLISHED"
sleep 6
ip netns exec fb nft delete table inet bed
for i in $(seq 40); do up && break; sleep 0.5; done
check "a keeps trying and the tunnel is up again after the peer was away for several sequences (R-IPSEC-28)" up
check "and it carries traffic" ip netns exec sa ping -c2 -W2 -I 10.1.0.1 10.2.0.1
grep -c "sending retransmit\|giving up after" "$W/a/log" >/dev/null 2>&1 && echo "a's log: $(grep -c 'sending retransmit' "$W/a/log") retransmits, $(grep -c 'giving up after' "$W/a/log") sequences given up"

# report-124, R-IPSEC-28: a start that failed for good. b's charon has no connection loaded when a starts the tunnel (b restarted strongswan in an apply):
# b answers NO_PROPOSAL_CHOSEN, which keyingtries does not retry. a's trap (start_action = trap|start) starts the tunnel again on the next packet.
printf "connections {\n}\n" > "$W/b/empty.conf"
sw b --load-conns --file "$W/b/empty.conf" >/dev/null 2>&1   # unloads the connection (swanctl has no unload verb)
sw b --terminate --ike bed --timeout 2 >/dev/null 2>&1
for i in $(seq 20); do up || break; sleep 0.25; done
sleep 2
check "a's start failed for good: b had no connection (NO_PROPOSAL_CHOSEN)" bash -c "! swanctl --list-sas --uri unix://$W/a/vici 2>/dev/null | grep -q ESTABLISHED"
sw b --load-all --file "$W/b/swanctl/swanctl.conf" >/dev/null 2>&1
sleep 3
check "nothing starts it again without traffic (the case the trap is for)" bash -c "! swanctl --list-sas --uri unix://$W/a/vici 2>/dev/null | grep -q ESTABLISHED"
ip netns exec sa ping -c1 -W1 -I 10.1.0.1 10.2.0.1 >/dev/null 2>&1   # the trap's acquire
for i in $(seq 20); do up && break; sleep 0.5; done
check "traffic from a's site starts the tunnel again (a's trap, R-IPSEC-28)" ip netns exec sa ping -c2 -W2 -I 10.1.0.1 10.2.0.1

# a reload (R-IPSEC-23): converge again and load again; the SA stays and the traffic flows
nsenter --net=/run/netns/fa "$DMZ_VPN" --state-dir "$W/a/vpn" reload sa >/dev/null 2>&1
sw a --load-all --file "$W/a/swanctl/swanctl.conf" >/dev/null 2>&1
check "after a reload the tunnel still carries traffic" ip netns exec sa ping -c2 -W2 -I 10.1.0.1 10.2.0.1

# removal (R-IPSEC-6): the namespace goes, the interface with it
nsenter --net=/run/netns/fa "$DMZ_VPN" --state-dir "$W/a/vpn" down sa >/dev/null 2>&1
check "dmz-vpn down removes the site namespace and its interface" bash -c "! ip netns list | grep -qx 'sa\b.*' && ! ip -n fa -o link show bed"
exit $fail
