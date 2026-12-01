#!/bin/sh
# dmzd. keepalived notify hook: notify.sh MASTER|BACKUP|FAULT|STOP
# Records the VRRP state for `dmzctl ha status`, drives conntrackd (as in the
# conntrack-tools primary-backup.sh example) and gates BIRD announcements.
STATE="${1:-}"
CT="/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf"
mkdir -p /run/dmz
PREV="$(cat /run/dmz/ha.state 2>/dev/null)"
echo "$STATE" > /run/dmz/ha.state.$$ && mv -f /run/dmz/ha.state.$$ /run/dmz/ha.state
# Role history (R-HA-29): one JSON line per change, the cause inferred (keepalived passes only the state); the last 100 lines are kept.
CAUSE=vrrp
case "$STATE" in FAULT) CAUSE=fault ;; STOP) CAUSE=stop ;; esac
[ "$(cat /run/dmz/ha.maint 2>/dev/null)" = 1 ] && CAUSE=maintenance
printf '{"ts":%s,"src":"ha","ev":"role","from":"%s","to":"%s","cause":"%s"}\n' "$(date +%s)" "${PREV:-none}" "$STATE" "$CAUSE" >> /run/dmz/ha.history
tail -n 100 /run/dmz/ha.history > /run/dmz/ha.history.$$ && mv -f /run/dmz/ha.history.$$ /run/dmz/ha.history
logger -t dmz-ha "VRRP state: $STATE"
[ -x /usr/lib/dmz/ha/wan.sh ] && /usr/lib/dmz/ha/wan.sh "$STATE"     # the WAN pivot first: it is what the outage is measured on
if [ -x /usr/lib/dmz/shaping.sh ]; then /usr/lib/dmz/shaping.sh role "$STATE" || logger -t dmz-ha "WAN shaping: role change failed"; fi
case "$STATE" in
MASTER)
    $CT -c || logger -t dmz-ha "conntrackd -c (commit external cache) failed"
    /usr/bin/dmzctl conn nat-heal --why "VRRP MASTER, after the commit" >/dev/null 2>&1 || logger -t dmz-ha "dmzctl conn nat-heal failed (R-NAT-9)"
    $CT -f || logger -t dmz-ha "conntrackd -f (flush caches) failed"
    $CT -R || logger -t dmz-ha "conntrackd -R (resync internal cache) failed"
    $CT -B || logger -t dmz-ha "conntrackd -B (bulk update to peer) failed"
    ;;
BACKUP)
    $CT -t || logger -t dmz-ha "conntrackd -t (shorten kernel timers) failed"
    $CT -n || logger -t dmz-ha "conntrackd -n (request resync) failed"
    ;;
FAULT)
    $CT -t || logger -t dmz-ha "conntrackd -t (shorten kernel timers) failed"
    ;;
esac
exit 0
