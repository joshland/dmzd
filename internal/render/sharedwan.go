// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// The shared WAN port of an HA pair (R-SW-*): rendered only with ha.wan.shared (R-SW-12).
const (
	sharedwanHaDir        = "/usr/lib/dmz/ha"
	sharedwanWanSh        = sharedwanHaDir + "/wan.sh"
	sharedwanHook         = sharedwanHaDir + "/dhcpcd-hook.sh"
	sharedwanCheck        = sharedwanHaDir + "/wan-check.sh"
	sharedwanGuardUnit    = "/etc/systemd/system/dmz-ha-guard.service"
	sharedwanGuardBin     = "/usr/bin/dmz-ha-guard"
	sharedwanGuardSetting = "/etc/dmz/ha-guard.json"
	sharedwanWanMetric    = 10 // R-SW-19: the shared default route wins over any underlay route
	// SharedWanStandbyMetric is the metric of the standby's default route through the LAN VIP (R-SW-35, Q-HA-4): above the WAN's, so it never competes with it.
	// R-HA-23 gap, R-SW-35: the standby default route via ha.vip.lan, for the node own traffic (Q-HA-4, Q-HA-44)
	SharedWanStandbyMetric = 2000
	SharedWanStandbyTable  = 2000
	// SharedWanBlackholeTable holds a blackhole default and is consulted last, by every packet: a packet a shared-WAN node would forward without a WAN is dropped
	// silently there, with no ICMP to the client and no conntrack entry (R-SW-48, Q-HA-44). Not the main table: a blackhole in main cannot be suppressed for the
	// node's own packets (the kernel does not apply suppress_prefixlength to an error route; checked in a network namespace, 2026-12-04).
	SharedWanBlackholeTable = 2001
	// The policy rules sit after the main table (32766): the node's own packets (iif lo) take the standby route, everything else the blackhole.
	SharedWanOwnRulePref = 32770
	// SharedWanReplyRulePref is the rule `from <own LAN address> lookup 2000`: the kernel's reverse-path check of a reply that comes back through the VIP looks
	// up the reply's source with the node's own address as the "source" of the lookup, so this rule gives it the road back (report-112). A forwarded packet has a
	// client's source and never matches it.
	SharedWanReplyRulePref     = 32769
	SharedWanBlackholeRulePref = 32771
)

// GuardAliveScript is the dead-man check of the guard (R-HA-43): keepalived runs it as a track_script of a pair with a lease witness.
const GuardAliveScript = sharedwanHaDir + "/guard-alive.sh"

// GuardAliveMax is how old the guard's status file may be (seconds) before the check fails. The guard writes it every tick (about a second); a restart by systemd takes a few seconds.
const GuardAliveMax = 10

const sharedwanGuardAliveScript = `#!/bin/sh
# dmzd: the guard of a pair with a lease witness is alive when it wrote its status file in the last ` + "10" + ` seconds (R-HA-43).
# keepalived tracks this script; a failing check is FAULT, so a holder whose guard was killed or hangs stops being MASTER (contract ha-lease 9.3 row 17).
f=/run/dmz/ha.guard
[ -f "$f" ] || exit 1
m=$(stat -c %Y "$f") || exit 1
[ $(( $(date +%s) - m )) -le 10 ]
`

// Constants other renderers (keepalived) refer to.
const (
	SharedWanCheck = sharedwanCheck
	SharedWanWanSh = sharedwanWanSh
)

var sharedwanGarpAt = []string{"0", "0.2", "0.5", "1", "2", "30"} // R-SW-11: six per pivot, four of them in the first second and a half (a bridge and a switch learn the MAC on the first that gets through)

func init() { Register("sharedwan", renderSharedwan) }

func sharedwanFill(tmpl string, kv ...string) string {
	return strings.NewReplacer(kv...).Replace(tmpl)
}

func sharedwanCommon(m *model.Model) []string {
	return []string{
		"@@WAN_SH@@", sharedwanWanSh, "@@HOOK@@", sharedwanHook, "@@GUARD_BIN@@", sharedwanGuardBin,
		"@@WAN_METRIC@@", strconv.Itoa(sharedwanWanMetric),
		"@@paths_HA_LEASE_ENV@@", paths.HALeaseEnv, "@@paths_STATE_DIR@@", paths.StateDir,
		"@@paths_HA_ACK_FILE@@", paths.HAAckFile, "@@paths_HA_GARP_FILE@@", paths.HAGarpFile,
		"@@paths_HA_PIVOT_FILE@@", paths.HAPivotFile, "@@paths_HA_STATE_FILE@@", paths.HAStateFile, "@@paths_HA_LOG_FILE@@", paths.HALogFile, "@@pivot_min@@", strconv.FormatInt(m.Ha.PivotMin(), 10), "@@paths_DHCPCD_BIN@@", sbin(m, "dhcpcd"), "@@CONNTRACK@@", sbin(m, "conntrack"),
		"@@paths_DHCPCD_CONF@@", paths.DhcpcdConf, "@@paths_DHCPCD_LEASE_DIR@@", paths.DhcpcdLeaseDir,
		"@@w@@", m.Wan.Name, "@@m_wan_name@@", m.Wan.Name,
	}
}

// sharedwanDhcpcdConf: R-SW-6 (the one dhcpcd instance); wan.dhcp_servers pin the accepted servers.
func sharedwanDhcpcdConf(m *model.Model) string {
	pins := ""
	for _, a := range m.Wan.DHCPServers {
		pins += "whitelist " + a.String() + "\n"
	}
	if pins != "" {
		pins = "# whitelist: wan.dhcp_servers, the only servers whose offers are accepted\n" + pins
	}
	return sharedwanFill(sharedwan_dhcpcd_conf, append(sharedwanCommon(m), "@@pins@@", pins)...)
}

func sharedwanWanScript(m *model.Model) string {
	sh := m.Ha.Shared
	announce, call := "", ""
	if sh.UnderlayAddr != nil { // R-SW-20: the underlay re-announces its own address in every state
		announce = "# announce the underlay's own address from the underlay (its own MAC); not counted in $GARP, that is the WAN address's R-SW-11 count\n" +
			"announce_underlay() {\n    ( /usr/bin/arping -U -c 2 -I $UNDER " + sh.UnderlayAddr.Addr.String() + " >/dev/null 2>&1 & )\n}\n\n"
		call = "    announce_underlay\n"
	}
	// R-SW-35 (Q-HA-4, schema 2 only: a v1 document keeps the formula's script byte for byte): while standby the node has a default route through the LAN VIP, so its own
	// DNS, NTP, package and alert traffic leaves through the active node; the MASTER pivot removes it before the shared WAN comes up.
	routeUp, routeDown, standbyNet := "", "", ""
	if m.StandbyRoute() {
		// Q-HA-44 (failover8): in the main table the route forwarded a client's packets between the two nodes at a takeover (a 62-hop loop, 3 ms), out of the
		// LAN with no NAT. It now lives in its own table that only the node's OWN packets consult (rule `iif lo`, after the main table's specific routes), and
		// the main table gets a silent blackhole default instead, so what the node would forward without a WAN is dropped before conntrack confirms it.
		tbl := strconv.Itoa(SharedWanStandbyTable)
		via := "default via " + m.Ha.VipLan.Addr.String() + " dev " + m.Lan0().Name + " table " + tbl
		routeUp = "    ip route del " + via + " 2>/dev/null    # leaving standby (R-SW-35)\n"
		bh := strconv.Itoa(SharedWanBlackholeTable)
		own, blk, rep := strconv.Itoa(SharedWanOwnRulePref), strconv.Itoa(SharedWanBlackholeRulePref), strconv.Itoa(SharedWanReplyRulePref)
		lan := m.Lan0().Addr.Addr.String()
		standbyNet = "    case \"$STATE\" in BACKUP|FAULT)    # before the WAN goes: no window in which a forwarded packet has no route; one ip call, idempotent (Q-HA-44, R-SW-48)\n" +
			"        ip -force -batch - 2>/dev/null <<EOF\n" +
			"rule del pref " + own + "\n" +
			"rule add iif lo lookup " + tbl + " pref " + own + "\n" +
			"rule del pref " + rep + "\n" +
			"rule add from " + lan + " lookup " + tbl + " pref " + rep + "\n" +
			"rule del pref " + blk + "\n" +
			"rule add lookup " + bh + " pref " + blk + "\n" +
			"route replace " + via + "\n" +
			"route replace blackhole default table " + bh + "\n" +
			"EOF\n" +
			"        ;; esac\n"
	}
	routeUp += timeRoleCall(m, "MASTER") // R-TIME-11: the active node takes the configured time servers, the standby follows the active node
	routeDown += timeRoleCall(m, "$STATE")
	var at []string
	at = append(at, sharedwanGarpAt...)
	return sharedwanFill(sharedwan_wan_script, append(sharedwanCommon(m),
		"@@sh_underlay@@", sh.Underlay, "@@sh_mac@@", sh.Mac, "@@at@@", strings.Join(at, " "),
		"@@announce@@", announce, "@@call@@", call, "@@route_up@@", routeUp, "@@route_down@@", routeDown, "@@standby_net@@", standbyNet)...)
}

// sharedwanGuardSettings is json.dumps(d, indent=2, sort_keys=True) of the guard's view of gateway.yml.
func sharedwanGuardSettings(m *model.Model) string {
	sh := m.Ha.Shared
	var witness, window any
	if sh.Witness != nil {
		witness = sh.Witness.String()
	}
	if sh.TakebackWindow != nil && *sh.TakebackWindow != "" {
		window = *sh.TakebackWindow
	} else if sh.TakebackWindow != nil {
		window = ""
	}
	d := map[string]any{
		"role": m.Ha.Role, "peer": m.Ha.Peer.String(), "ha_address": m.Ha.Link.Addr.Addr.String(),
		"peer_lan": sh.PeerLan.String(), "witness": witness, "sync_port": sh.SyncPort, "sync_key_file": sh.SyncKeyFile,
		"takeback": map[string]any{"mode": sh.TakebackMode, "delay": sh.TakebackDelay, "window": window, "max": sh.TakebackMax,
			"period": sh.TakebackPeriod},
		"wan": m.Wan.Name, "lan": m.Lan0().Name, "dhcp": len(m.DhcpLans()) > 0,
	}
	if m.Ha.Overlay.Active() { // R-SW-43: pairing changes what the guard gates, so the guard reloads
		d["overlay"] = true
	}
	if dm := haDampingSettings(m.Ha.Damping); dm != nil {
		d["damping"] = dm
	}
	return pyJSONDumps(d) + "\n"
}

// renderSharedwan: R-SW-12 (nothing without ha.wan.shared), R-SW-5, R-SW-6, R-SW-11.
func renderSharedwan(m *model.Model, p *plan.Plan) {
	if splitGuarded(m) {
		renderSplitGuard(m, p)
		return
	}
	if vipGuarded(m) {
		renderVipGuard(m, p)
		renderHAPin(m, p) // R-HA-58
		return
	}
	if m.Ha == nil || m.Ha.Shared == nil {
		return
	}
	p.AddPackage("dhcpcd", "iputils")
	p.Own(paths.DhcpcdConf, sharedwanGuardUnit, sharedwanGuardSetting)
	p.AddFile(paths.DhcpcdConf, sharedwanDhcpcdConf(m), plan.Component("ha"), plan.Notify("restart dhcpcd-wan")) // R-SW-46, Q-HA-35
	p.AddFile(sharedwanWanSh, sharedwanWanScript(m), plan.Mode(0o755), plan.Component("ha"))
	p.AddFile(sharedwanHook, sharedwanFill(sharedwan_hook_script, append(sharedwanCommon(m), "@@tunnel_update@@", sharedwanTunnelUpdate(m)+natHealHook(m))...), plan.Mode(0o755), plan.Component("ha"))
	p.AddFile(sharedwanCheck, sharedwanFill(sharedwan_check_script, sharedwanCommon(m)...), plan.Mode(0o755), plan.Component("ha"))
	if m.Ha.WitnessLease != nil { // R-HA-43
		p.AddFile(GuardAliveScript, sharedwanGuardAliveScript, plan.Mode(0o755), plan.Component("ha"))
	}
	p.AddFile(sharedwanGuardUnit, sharedwanFill(sharedwan_guard_unit, sharedwanCommon(m)...), plan.Component("ha"),
		plan.Notify("daemon-reload", "restart dmz-ha-guard"))
	p.AddFile(sharedwanGuardSetting, sharedwanGuardSettings(m), plan.Component("ha"), plan.Notify("reload dmz-ha-guard"))
	p.AddService("dmz-ha-guard.service", "ha", true, "started")
	renderHAPin(m, p) // R-HA-58
}

// sharedwanTunnelUpdate is what the lease hook adds when a 6in4 tunnel ends on the shared WAN address (schema v2): the broker learns the new address at once,
// not at the next 5-minute timer. Empty without a tunnel that has an update job, so the formula's goldens are unchanged.
func sharedwanTunnelUpdate(m *model.Model) string {
	if v6 := m.Wan.IPv6; v6 == nil || v6.Mode != "tunnel" || v6.Tunnel.Update == nil {
		return ""
	}
	return `    # the 6in4 tunnel ends on this address: tell the broker where it is now (only when it changed)
    [ "$old" != "$new_ip_address" ] && ( /usr/bin/dmzctl ipv6 tunnel update --if-changed >/dev/null 2>&1 & )
`
}

// natHealHook is R-NAT-9 in dhcpcd's hook: once the shared WAN has its lease (a fresh one after a pivot without a copied lease, a confirmed one, a new
// address), the conntrack entries that leave it with a LAN source and no NAT are deleted, in the background so dhcpcd is not held up. Empty without a
// lan -> wan NAT rule.
func natHealHook(m *model.Model) string {
	if len(m.LanNatNets()) == 0 {
		return ""
	}
	return `    # R-NAT-9: a flow that began while this node had no NAT for it (a pivot, conntrackd's commit) is translated from its next packet
    ( /usr/bin/dmzctl conn nat-heal --why "dhcpcd $reason on $interface" >/dev/null 2>&1 & )
`
}

// vipGuardSettings is the guard's view of gateway.yml for a VIP pair (R-HA-33): its only job is to change when a guard-relevant setting changes, so the apply
// reloads the guard (R-SW-22). A VIP pair has no witness, no takeback and no shared-WAN keys; peer_lan is the peer's LAN address when the document names one.
func vipGuardSettings(m *model.Model) string {
	var peerLan any
	if m.Ha.PeerLanAddr.IsValid() {
		peerLan = m.Ha.PeerLanAddr.String()
	}
	d := map[string]any{
		"role": m.Ha.Role, "peer": m.Ha.Peer.String(), "ha_address": m.Ha.Link.Addr.Addr.String(), "peer_lan": peerLan,
		"sync_port": m.Ha.SyncPort, "sync_key_file": m.Ha.SyncKeyFile, "wan": m.Wan.Name, "lan": m.Lan0().Name, "dhcp": len(m.DhcpLans()) > 0,
	}
	if m.Ha.Overlay.Active() { // R-SW-43: pairing changes what the guard gates (Kea HA is on the overlay), so the guard reloads
		d["overlay"] = true
	}
	if dm := haDampingSettings(m.Ha.Damping); dm != nil {
		d["damping"] = dm
	}
	if f := m.Ha.WanCheckFall; f != nil { // Q-HA-34: a change reloads the guard; a pair that does not set it renders the file it did
		d["wan_check"] = map[string]any{"fall": *f}
	}
	return pyJSONDumps(d) + "\n"
}

// renderVipGuard is the guard unit of a VIP pair (Q-HA-18 = A, R-HA-33): the same small process as the shared-WAN guard, started before keepalived, whose
// hold file keepalived tracks (kaGuarded). Rendered only when the pair names ha.sync_key_file (vipGuarded).
func renderVipGuard(m *model.Model, p *plan.Plan) {
	p.Own(sharedwanGuardUnit, sharedwanGuardSetting)
	p.AddFile(sharedwanGuardUnit, sharedwanFill(vip_guard_unit, "@@GUARD_BIN@@", sharedwanGuardBin), plan.Component("ha"),
		plan.Notify("daemon-reload", "restart dmz-ha-guard"))
	p.AddFile(sharedwanGuardSetting, vipGuardSettings(m), plan.Component("ha"), plan.Notify("reload dmz-ha-guard"))
	p.AddService("dmz-ha-guard.service", "ha", true, "started")
}

// splitGuarded is a split-ha node: its guard runs the elections (R-SPLIT-11), so no keepalived is rendered.
func splitGuarded(m *model.Model) bool { return m.Ha != nil && m.Ha.IsSplit() }

// splitGuardSettings is the guard's view of a split node's document: it changes when an election input changes, so the apply reloads the
// guard (R-SW-22), which reports whether the change waits for its next start.
func splitGuardSettings(m *model.Model) string {
	var slices []any
	for _, s := range m.Ha.Split.Slices {
		var lan []any
		for _, v := range s.Lan {
			lan = append(lan, map[string]any{"zone": v.Zone, "vip": v.Vip.String()})
		}
		var wan any
		if s.Wan != nil {
			wan = s.Wan.String()
		}
		slices = append(slices, map[string]any{"name": s.Name, "owner": s.Owner, "lan": lan, "wan": wan})
	}
	d := map[string]any{"mode": "split", "role": m.Ha.Role, "vrid": m.Ha.Vrid, "preempt": m.Ha.Preempt, "sync_key_file": m.Ha.SyncKeyFile,
		"ha_interface": m.Ha.Link.Name, "wan": m.Wan.Name, "wan_check": map[string]any{"fall": m.Ha.WanFall()}, "slices": slices}
	return pyJSONDumps(d) + "\n"
}

// renderSplitGuard is the guard unit of a split node (R-SPLIT-11, SPLIT-HA-ROUND1 step 4).
func renderSplitGuard(m *model.Model, p *plan.Plan) {
	p.Own(sharedwanGuardUnit, sharedwanGuardSetting)
	p.AddFile(sharedwanGuardUnit, sharedwanFill(split_guard_unit, "@@GUARD_BIN@@", sharedwanGuardBin), plan.Component("ha"),
		plan.Notify("daemon-reload", "restart dmz-ha-guard"))
	p.AddFile(sharedwanGuardSetting, splitGuardSettings(m), plan.Component("ha"), plan.Notify("reload dmz-ha-guard"))
	p.AddService("dmz-ha-guard.service", "ha", true, "started")
}
