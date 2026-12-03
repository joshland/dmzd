#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# The local IPsec bed (R-IPSEC-20, the tier below the rigs): two site namespaces on one host, one strongSwan charon in each, a route-based tunnel
# (XFRM interface, if_id) between them. No root: run it as `unshare -Urnm tests/ipsec/bed.sh` (tests/test_ipsec_bed.py does). Needs strongswan
# (swanctl, /usr/lib/strongswan/charon) and the kernel modules xfrm_interface and esp4; exits 77 (skip) when it cannot run, 1 on a failed check.
#
# Proven 2026-12-03 on Arch (strongSwan 6.1.0, kernel 7.3.6): IKE_SA, CHILD_SA with if_id, ping across the XFRM interfaces.
set -u
CHARON=${CHARON:-/usr/lib/strongswan/charon}
[ -x "$CHARON" ] && command -v swanctl >/dev/null || { echo "SKIP strongswan not installed"; exit 77; }
mount -t tmpfs t /run 2>/dev/null || { echo "SKIP cannot mount /run"; exit 77; }
W=$(mktemp -d); trap 'kill $(cat "$W"/*/charon.pid 2>/dev/null) 2>/dev/null; pkill -9 -x charon 2>/dev/null; rm -rf "$W"' EXIT   # this runs in its own pid-less user namespace: every charon here is ours
fail=0
check() { if "${@:2}" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

ip netns add a && ip netns add b || { echo "SKIP no network namespaces"; exit 77; }
ip link add va type veth peer name vb
ip link set va netns a; ip link set vb netns b
ip -n a addr add 192.0.2.1/24 dev va; ip -n b addr add 192.0.2.2/24 dev vb
for n in a b; do ip -n $n link set lo up; done
ip -n a link set va up; ip -n b link set vb up
ip -n a link add xfrm-t type xfrm dev va if_id 7 2>/dev/null || { echo "SKIP kernel has no xfrm_interface (reboot after a kernel update?)"; exit 77; }
ip -n b link add xfrm-t type xfrm dev vb if_id 7

conf() { # me local peer peerid lnet rnet
  mkdir -p "$W/$1"
  cat > "$W/$1/strongswan.conf" <<C
charon {
  load_modular = yes
  piddir = $W/$1
  plugins { include /etc/strongswan.d/charon/*.conf }
}
charon { plugins { vici { socket = unix://$W/$1/vici } } }
C
  cat > "$W/$1/swanctl.conf" <<C
connections {
  t {
    version = 2
    local_addrs = $2
    remote_addrs = $3
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = psk
      id = $1 }
    remote { auth = psk
      id = $4 }
    children {
      c {
        local_ts = 10.$5.0.0/24
        remote_ts = 10.$6.0.0/24
        esp_proposals = aes256gcm16
        if_id_in = 7
        if_id_out = 7
        start_action = none
      }
    }
  }
}
secrets {
  ike-t {
    id-a = a
    id-b = b
    secret = "bedsecret0123456789abcdef"
  }
}
C
}
conf a 192.0.2.1 192.0.2.2 b 1 2
conf b 192.0.2.2 192.0.2.1 a 2 1
for n in a b; do
  # a private /run per charon: the pid file is /var/run/charon.pid
  STRONGSWAN_CONF=$W/$n/strongswan.conf ip netns exec $n unshare -m bash -c 'mount -t tmpfs t /run; exec '"$CHARON" >"$W/$n/log" 2>&1 &
done
for i in $(seq 60); do [ -S "$W/a/vici" ] && [ -S "$W/b/vici" ] && break; sleep 0.25; done
sw() { local n=$1; shift; swanctl "$@" --uri "unix://$W/$n/vici"; }
for n in a b; do sw $n --load-all --file "$W/$n/swanctl.conf" >/dev/null 2>&1; done
ip -n a addr add 10.1.0.1/24 dev xfrm-t; ip -n b addr add 10.2.0.1/24 dev xfrm-t
ip -n a link set xfrm-t up; ip -n b link set xfrm-t up
ip -n a route add 10.2.0.0/24 dev xfrm-t; ip -n b route add 10.1.0.0/24 dev xfrm-t

check "initiate" sw a --initiate --child c
check "ping through the tunnel" ip netns exec a ping -c2 -W2 -I 10.1.0.1 10.2.0.1
check "the SA carries the traffic (ESP byte counter above zero)" bash -c "ip -n a -s xfrm state | grep -A2 'bytes' | grep -Eq '^\s+[1-9][0-9]*\(bytes\)|[1-9][0-9]*\(bytes\)'"
check "the XFRM interface is in the site namespace only (R-IPSEC-6)" bash -c "! ip -o link show xfrm-t && ip -n a -o link show xfrm-t && ip -n b -o link show xfrm-t"
check "an ESP SA is installed" bash -c "ip -n a xfrm state | grep -q 'proto esp'"
exit $fail
