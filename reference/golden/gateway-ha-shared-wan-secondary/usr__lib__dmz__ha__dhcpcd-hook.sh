#!/bin/sh
# dmzd. dhcpcd's script for wan0 (SPEC 9.9.6): keeps the lease in shell form for the standby's copy and for the
# pivot's address-at-once step, and records the first DHCP answer since the last pivot (dmzctl ha status).
[ "$interface" = "wan0" ] || exit 0
case "$reason" in
BOUND|REBOOT|RENEW|REBIND)
    now=$(date +%s)
    old=""
    [ -r /var/lib/dmz/wan-lease.env ] && old=$(sed -n 's/^LEASE_IP=//p' /var/lib/dmz/wan-lease.env)
    mkdir -p /var/lib/dmz
    {
        echo "LEASE_IP=$new_ip_address"
        echo "LEASE_PREFIX=${new_subnet_cidr:-24}"
        echo "LEASE_ROUTER=${new_routers%% *}"
        echo "LEASE_TIME=${new_dhcp_lease_time:-3600}"
        echo "LEASE_SERVER=$new_dhcp_server_identifier"
        echo "LEASE_OBTAINED=$now"
    } > /var/lib/dmz/wan-lease.env.$$ && mv -f /var/lib/dmz/wan-lease.env.$$ /var/lib/dmz/wan-lease.env
    [ -e /run/dmz/ha.ack ] || date +%s.%N > /run/dmz/ha.ack
    # the ISP gave another address than the copied lease: NAT'd flows to the old one cannot survive (SPEC 9.9.6 step 5)
    if [ -n "$old" ] && [ "$old" != "$new_ip_address" ]; then
        printf 'dmz-ha: %s\n' "WAN address changed $old -> $new_ip_address: flushing conntrack entries of the old one" >> /run/dmz/keepalived.log 2>/dev/null     # R-HA-56: never the journal on a takeover (report-129)
        /usr/bin/conntrack -D -q "$old" >/dev/null 2>&1
    fi
    # R-NAT-9: a flow that began while this node had no NAT for it (a pivot, conntrackd's commit) is translated from its next packet
    ( /usr/bin/dmzctl conn nat-heal --why "dhcpcd $reason on $interface" >/dev/null 2>&1 & )
    ;;
esac
exit 0
