#!/bin/sh
# dmzd. keepalived's WAN check on a shared WAN port (SPEC 9.9.6): a node without wan0 (the standby) is never
# demoted for lacking a WAN it may not have; the active node pings the DHCP gateway through wan0.
ip link show wan0 >/dev/null 2>&1 || exit 0
gw=$(ip -4 route show default dev wan0 2>/dev/null | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1)
[ -n "$gw" ] || gw=$(sed -n 's/^LEASE_ROUTER=//p' /var/lib/dmz/wan-lease.env 2>/dev/null)
[ -n "$gw" ] || exit 0
exec /usr/bin/ping -c 1 -W 1 -I wan0 "$gw" >/dev/null 2>&1
