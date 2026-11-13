#!/bin/sh
# dmzd: time sources of a shared-WAN node (R-TIME-11). The active node uses the configured list, the standby follows the active node.
# usage: role.sh [MASTER|BACKUP|FAULT|STOP] [pivot]
ROLE="${1:-}"
[ -n "$ROLE" ] || ROLE=$(cat /run/dmz/ha.state 2>/dev/null)
case "$ROLE" in MASTER) src=active ;; *) src=follower ;; esac
DIR=/run/dmz/chrony-sources.d
mkdir -p "$DIR" || exit 0
cp /etc/dmz/time/$src.sources "$DIR/dmz.tmp.$$" 2>/dev/null && chmod 644 "$DIR/dmz.tmp.$$" && mv -f "$DIR/dmz.tmp.$$" "$DIR/dmz.sources"
# chronyd reads the directory when it starts; a running one is told to read it again
chronyc reload sources >/dev/null 2>&1
if [ "${2:-}" = pivot ] && [ "$src" = active ]; then
    sleep 20; chronyc burst 4/4 >/dev/null 2>&1
fi
exit 0
