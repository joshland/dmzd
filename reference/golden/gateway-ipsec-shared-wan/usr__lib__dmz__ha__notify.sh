#!/bin/sh
# dmzd. keepalived notify hook: notify.sh MASTER|BACKUP|FAULT|STOP
# Records the VRRP state for `dmzctl ha status`, drives conntrackd (as in the
# conntrack-tools primary-backup.sh example) and gates BIRD announcements.
STATE="${1:-}"
CT="/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf"
# R-HA-48: where the time of a pivot goes. tm reads /proc/uptime (a shell builtin read, no fork, 10 ms resolution) and steps writes one journal line with every mark as
# milliseconds after the first; the awk runs after the hot path. The same uptime clock in notify.sh and wan.sh lines up the two.
tm() { read tu _ < /proc/uptime; TL="$TL $1=$tu"; }
steps() { logger -t dmz-ha "notify $STATE steps (ms after start, uptime ${TL# *=}):$(echo "$TL" | awk '{ for (i = 1; i <= NF; i++) { split($i, b, "="); if (i == 1) t = b[2]; printf " %s=+%d", b[1], (b[2] - t) * 1000 } }')"; }
tm start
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
tm history
# R-HA-14 (Q-HA-47 1B): conntrackd runs without an external cache, so the peer's entries are already in this node's kernel table: nothing to commit.
[ -x /usr/lib/dmz/ha/wan.sh ] && /usr/lib/dmz/ha/wan.sh "$STATE"     # the WAN pivot first: it is what the outage is measured on
tm wan
case "$STATE" in
MASTER)
    out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER" 2>&1) || logger -t dmz-ha "dmzctl conn nat-heal failed (R-NAT-9): $(printf %s "$out" | head -c 300)"
    tm heal
    $CT -f || logger -t dmz-ha "conntrackd -f (flush caches) failed"
    $CT -R || logger -t dmz-ha "conntrackd -R (resync internal cache) failed"
    $CT -B || logger -t dmz-ha "conntrackd -B (bulk update to peer) failed"
    ;;
BACKUP)
    # the kernel timers are shortened only on leaving MASTER (this node's own flows, which the new master now owns): the kernel table also holds
    # the peer's flows (Q-HA-47 1B), and after a FAULT the peer may be dead and never refresh them (report-81: the idle flows would be lost)
    [ "$PREV" = MASTER ] && { $CT -t || logger -t dmz-ha "conntrackd -t (shorten kernel timers) failed"; }
    $CT -n || logger -t dmz-ha "conntrackd -n (request resync) failed"
    ;;
FAULT)
    [ "$PREV" = MASTER ] && { $CT -t || logger -t dmz-ha "conntrackd -t (shorten kernel timers) failed"; }
    ;;
esac
tm conntrackd
case "$STATE" in
MASTER) systemctl --no-block start strongswan.service || logger -t dmz-ha "cannot start strongswan" ;;
*) systemctl --no-block stop strongswan.service 2>/dev/null || true ;;
esac
tm ipsec
tm done
steps
exit 0
