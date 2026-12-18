// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// split-ha (R-SPLIT-1 to R-SPLIT-7, Q-HA-48): one election per slice in the guard (R-SPLIT-11), each node MASTER of its own slice, Kea and the NAT told which slice a
// client belongs to. The notify chain keepalived ran stays: the guard runs it (R-ELECT-19).

// kaSplitNotifyScript is notify.sh of a split-ha node: `notify.sh <slice> MASTER|BACKUP|FAULT|STOP`. It records the slice's state (/run/dmz/ha.slice.<name>, which
// `dmzctl ha status` shows), writes the aggregate /run/dmz/ha.state the other readers use (MASTER while the node carries any slice, FAULT when none and one is
// in FAULT, else BACKUP), keeps the role history with the slice named, and drives conntrackd (R-SPLIT-7).
func kaSplitNotifyScript(m *model.Model) string {
	gate, vpn, heal := "", "", ""
	if m.UsesBird() || (m.Routing != nil && m.Routing.BGP != nil) {
		gate = fmt.Sprintf("[ -x %s ] && %s\n", kaBirdGate, kaBirdGate)
	}
	for _, ns := range m.HASiteNamespaces() {
		vpn += fmt.Sprintf("systemctl --no-block reload dmz-vpn@%s.service 2>/dev/null || log \"cannot reload dmz-vpn@%s\"\n", ns, ns)
	}
	if len(m.LanNatNets()) > 0 {
		heal = `    out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER of slice $SLICE" 2>&1) || log "dmzctl conn nat-heal failed (R-NAT-9): $(printf %s "$out" | head -c 300)"` + "\n"
	}
	return `#!/bin/sh
# dmzd. keepalived notify hook of a split-ha node (R-SPLIT-4, R-SPLIT-7): notify.sh <slice> MASTER|BACKUP|FAULT|STOP
# Records the slice's VRRP state for ` + "`dmzctl ha status`" + `, the aggregate state, the role history, and drives conntrackd.
SLICE="${1:-}"
STATE="${2:-}"
CT="` + sbin(m, "conntrackd") + ` -C /etc/conntrackd/conntrackd.conf"
` + haLogFn + `
case "$SLICE" in ""|*[!a-z0-9-]*) log "notify: bad slice name '$SLICE'"; exit 0 ;; esac
mkdir -p /run/dmz
SF=` + paths.HASliceStatePrefix + `$SLICE
PREV="$(cat $SF 2>/dev/null)"
echo "$STATE" > $SF.$$ && mv -f $SF.$$ $SF
# the aggregate: MASTER while this node carries any slice; FAULT when it carries none and a slice is in FAULT; else BACKUP
AGG=BACKUP
for f in ` + paths.HASliceStatePrefix + `*; do
    [ -f "$f" ] || continue
    case "$(cat "$f" 2>/dev/null)" in
    MASTER) AGG=MASTER; break ;;
    FAULT) AGG=FAULT ;;
    esac
done
echo "$AGG" > ` + paths.HAStateFile + `.$$ && mv -f ` + paths.HAStateFile + `.$$ ` + paths.HAStateFile + `
CAUSE=vrrp
case "$STATE" in FAULT) CAUSE=fault ;; STOP) CAUSE=stop ;; esac
[ "$(cat ` + paths.HAMaintFile + ` 2>/dev/null)" = 1 ] && CAUSE=maintenance
printf '{"ts":%s,"src":"ha","ev":"role","slice":"%s","from":"%s","to":"%s","cause":"%s"}\n' "$(date +%s)" "$SLICE" "${PREV:-none}" "$STATE" "$CAUSE" >> ` + paths.HAHistoryFile + `
tail -n 100 ` + paths.HAHistoryFile + ` > ` + paths.HAHistoryFile + `.$$ && mv -f ` + paths.HAHistoryFile + `.$$ ` + paths.HAHistoryFile + `
log "VRRP state of slice $SLICE: $STATE (this node: $AGG)"
# R-SPLIT-7: conntrackd runs without an external cache and both nodes send, so the peer's entries are already in this node's kernel table: a slice that moves here
# commits nothing. MASTER tells the peer our flows again; a slice given up (BACKUP) asks the peer for its table.
case "$STATE" in
MASTER)
` + heal + `    $CT -B || log "conntrackd -B (bulk update to peer) failed"
    ;;
BACKUP)
    $CT -n || log "conntrackd -n (request resync) failed"
    ;;
esac
` + vpn + gate + `exit 0
`
}

// splitSnatRules are the postrouting rules of split-ha (R-SPLIT-6): each slice's clients leave toward the ISP from the slice's WAN VIP, so that the node that holds the
// slice after a failure keeps the source address of the connections it took over. They come before the generic "lan -> wan" rule, which keeps the first slice's WAN
// VIP for every client no slice claims. Empty without a WAN VIP on the slices.
func splitSnatRules(m *model.Model, wan string) (rules []string, why []string) {
	if !m.Ha.IsSplit() {
		return nil, nil
	}
	for _, s := range m.Ha.Split.Slices {
		if s.Wan == nil {
			continue
		}
		nets := s.ClientNets()
		if len(nets) == 0 {
			continue
		}
		rules = append(rules, fmt.Sprintf(`oifname "%s" ip saddr { %s } counter snat ip to %s`, wan, strings.Join(nets, ", "), s.Wan.Addr))
		why = append(why, "lan -> wan, slice "+s.Name)
	}
	return rules, why
}
