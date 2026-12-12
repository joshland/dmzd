// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// split-ha (R-SPLIT-1 to R-SPLIT-7, Q-HA-48): one VRRP instance per slice, each node MASTER of its own slice, Kea and the NAT told which slice a client belongs to.

// kaSplitPreemptDelay is how long a returning owner waits before it takes its slice back when ha.preempt is true (R-SPLIT-5); without it failback is manual.
const kaSplitPreemptDelay = 300

// kaSplitInstance is the keepalived instance name of a slice (R-SPLIT-4).
func kaSplitInstance(s *model.Slice) string {
	return "DMZ_" + strings.ToUpper(strings.ReplaceAll(s.Name, "-", "_"))
}

// kaSplitVips lists a slice's VIPs with their devices, WAN last (R-SPLIT-1): all of them are in the slice's one instance, so they move together.
func kaSplitVips(m *model.Model, s *model.Slice) []kaVip {
	var out []kaVip
	for _, v := range s.Lan {
		out = append(out, kaVip{v.Vip.String(), v.Zone})
	}
	if s.Wan != nil {
		out = append(out, kaVip{s.Wan.String(), m.Wan.Name})
	}
	return out
}

// kaSplitConfText is keepalived.conf of a split-ha node (R-SPLIT-4): the node's own slices at priority 150 and the peer's at 100, so each node is MASTER of its own and
// BACKUP of the other's; no preemption unless asked for (R-SPLIT-5); a node that loses its WAN gateway, a tracked interface or goes into maintenance yields every slice.
func kaSplitConfText(m *model.Model) string {
	ha := m.Ha
	var l []string
	add := func(s ...string) { l = append(l, s...) }
	add("! dmzd from /etc/dmz/gateway.yml - do not edit.",
		"! split-ha (R-SPLIT-4): one VRRP instance per slice, each carrying all the slice's VIPs; the node's own slices are MASTER while both nodes are up.",
		"global_defs {",
		"    router_id "+m.Hostname,
		"    enable_script_security",
		"    script_user root",
		"    vrrp_check_unicast_src          # SR-008: an advert from an address that is not the configured peer is ignored",
		"    vrrp_no_swap                    # R-HA-58: the VRRP process keeps its memory locked: a hung disk cannot stop an advert or a takeover",
		"    checker_no_swap",
		"}",
		"",
		"track_file dmz_maint {",
		fmt.Sprintf("    file %q", paths.HAMaintFile),
		fmt.Sprintf("    weight %d", kaMaintW),
		"    init_file 0",
		"}",
		"")
	trackScript := m.Wan.Mode == "gateway" && m.Wan.Gateway != nil
	if trackScript {
		add("vrrp_script dmz_wan_check {",
			fmt.Sprintf("    script %q", fmt.Sprintf("/usr/bin/ping -c 1 -W 1 -I %s %s", m.Wan.Name, m.Wan.Gateway)),
			"    interval 2", "    timeout 3", fmt.Sprintf("    fall %d", ha.WanFall()), "    rise 2",
			fmt.Sprintf("    weight %d", kaWanCheckW),
			"}", "")
	}
	for _, s := range ha.Split.Slices {
		prio := 100
		if s.Owner == ha.Role {
			prio = 150
		}
		add("vrrp_instance "+kaSplitInstance(s)+" {",
			"    # slice "+s.Name+", owner "+s.Owner,
			"    state BACKUP", // nopreempt needs BACKUP; the owner's higher priority wins the first election
			"    interface "+ha.Link.Name,
			fmt.Sprintf("    virtual_router_id %d", s.Vrid),
			fmt.Sprintf("    priority %d", prio),
			"    advert_int 1")
		if ha.Preempt {
			add(fmt.Sprintf("    preempt_delay %d", kaSplitPreemptDelay))
		} else {
			add("    nopreempt")
		}
		add("    unicast_src_ip "+ha.Link.Addr.Addr.String(),
			"    unicast_peer {",
			"        "+ha.Peer.String(),
			"    }",
			"    authentication {",
			"        auth_type PASS",
			"        auth_pass "+kaSecret,
			"    }",
			"    virtual_ipaddress {")
		for _, v := range kaSplitVips(m, s) {
			add(fmt.Sprintf("        %s dev %s", v.cidr, v.dev))
		}
		add("    }", "    track_interface {")
		for _, z := range m.Lans {
			add("        " + z.Name)
		}
		add("        "+m.Wan.Name, "    }")
		if trackScript {
			add("    track_script {", "        dmz_wan_check", "    }")
		}
		add("    track_file {", "        dmz_maint", "    }",
			fmt.Sprintf("    notify_master \"%s %s MASTER\"", kaNotify, s.Name),
			fmt.Sprintf("    notify_backup \"%s %s BACKUP\"", kaNotify, s.Name),
			fmt.Sprintf("    notify_fault \"%s %s FAULT\"", kaNotify, s.Name),
			fmt.Sprintf("    notify_stop \"%s %s STOP\"", kaNotify, s.Name),
			"}", "")
	}
	return strings.Join(l, "\n")
}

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
CT="/usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf"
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
