// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("keepalived", renderKeepalived) }

// Constants of renderers that live in other files; copies of sharedwan.CHECK, sharedwan.WAN_SH, radvd.SERVICE,
// bird.GATE_SCRIPT and tunnel6.TIMER_NAME of the formula.
const (
	kaWanCheck  = "/usr/lib/dmz/ha/wan-check.sh"    // sharedwan.CHECK
	kaWanSh     = "/usr/lib/dmz/ha/wan.sh"          // sharedwan.WAN_SH
	kaRadvdUnit = "radvd.service"                   // radvd.SERVICE
	kaBirdGate  = "/usr/lib/dmz/ha/bird-gate.sh"    // bird.GATE_SCRIPT
	kaTimerName = "dmz-he-update.timer"             // tunnel6.TIMER_NAME
	kaConf      = "/etc/keepalived/keepalived.conf" // R-HA-1
	kaHaDir     = "/usr/lib/dmz/ha"                 // R-HA-1
	kaNotify    = kaHaDir + "/notify.sh"            // R-HA-1
	kaIPv6      = kaHaDir + "/ipv6.sh"              // R-HA-1: the IPv6 pieces that follow the VRRP state
	kaDropin    = "/etc/systemd/system/keepalived.service.d/dmz-ha.conf"
	// R-SEC-30: the plan carries a placeholder, never the secret
	kaSecret     = "@@HA_SECRET@@" // R-HA-1: replaced by the apply with the secret file's content
	kaMaintW     = -80             // R-HA-3: 150-80 = 70 < 100, a demoted primary yields
	kaWanCheckW  = -60             // R-HA-3: lost uplink, primary 90 < 100
	kaHoldWeight = 0               // R-SW: shared WAN, a non-zero hold file puts the instance in FAULT
)

// vipGuarded is a VIP pair (no shared WAN) whose guard runs: it names ha.sync_key_file (Q-HA-18, R-HA-33). The key is the switch: a pair that has none
// keeps the notify-script path alone, and a guard that cannot start must never hold a node in FAULT.
func vipGuarded(m *model.Model) bool {
	return m.Ha != nil && m.Ha.Shared == nil && !m.Ha.IsSplit() && m.Ha.SyncKeyFile != "" // split-ha has its own guard (splitGuarded, R-SPLIT-11)
}

// kaGuarded is every pair whose keepalived follows the guard's hold file: a shared-WAN pair and a guarded VIP pair.
func kaGuarded(m *model.Model) bool { return m.Ha != nil && (m.Ha.Shared != nil || vipGuarded(m)) }

func kaPrio(role string) int {
	if role == "primary" {
		return 150
	}
	return 100
}

type kaVip struct{ cidr, dev string }

// kaVips lists every shared address with the interface it is pinned to (R-HA-2).
func kaVips(m *model.Model) []kaVip {
	ha := m.Ha
	out := []kaVip{{ha.VipLan.String(), m.Lan0().Name}}
	if ha.VipWan != nil {
		out = append(out, kaVip{ha.VipWan.String(), m.Wan.Name})
	}
	var wanNets []string
	if m.Wan.Addr != nil {
		wanNets = append(wanNets, m.Wan.Addr.Net.String())
	}
	for _, s := range m.Wan.Secondary {
		wanNets = append(wanNets, s.Net.String())
	}
	for _, v := range ha.VipSecondary {
		in := func(l []string) bool {
			for _, x := range l {
				if x == v.Net.String() {
					return true
				}
			}
			return false
		}
		placed := false
		for _, z := range m.Lans { // R-HA-19: a secondary VIP may be in any zone's network
			var zoneNets []string
			for _, n := range z.Networks() {
				zoneNets = append(zoneNets, n.String())
			}
			if in(zoneNets) {
				out = append(out, kaVip{v.String(), z.Name})
				placed = true
				break
			}
		}
		if !placed && in(wanNets) {
			out = append(out, kaVip{v.String(), m.Wan.Name})
		}
	}
	// R-HA-19 (Q-HA-30): the VIPs of the zones after the first, in the order of the zones and as written; they are in the same instance, so they move together
	for _, z := range m.Lans[1:] {
		for _, v := range ha.VipZones[z.Name] {
			out = append(out, kaVip{v.String(), z.Name})
		}
	}
	return out
}

func kaConfText(m *model.Model) string {
	ha := m.Ha
	shared := ha.Shared != nil
	preferMaster := ha.IsPrimary() && ha.Preempt && !shared
	var l []string
	add := func(s ...string) { l = append(l, s...) }
	maintW := kaMaintW
	if shared {
		maintW = 0
	}
	add("! dmzd from /etc/dmz/gateway.yml - do not edit.",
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
		fmt.Sprintf("    weight %d", maintW),
		"    init_file 0",
		"}",
		"",
		"track_file dmz_held {",
		fmt.Sprintf("    file %q", paths.HAHeldFile),
		"    weight 0                # R-HA-59: `dmzctl ha hold on` = FAULT, no shared address; on disk, so a reboot keeps it",
		"    init_file 0",
		"}",
		"")
	if kaGuarded(m) {
		add("track_file dmz_hold {",
			fmt.Sprintf("    file %q", paths.HAHoldFile),
			fmt.Sprintf("    weight %d", kaHoldWeight),
			"    init_file 1             # no file yet (boot) = held: dmz-ha-guard releases it (SPEC 9.9.4)",
			"}",
			"")
	}
	script := ""
	trackScript := false
	wanFile := vipGuarded(m) && m.Wan.Mode == "gateway" && m.Wan.Gateway != nil
	if wanFile { // R-HA-25 class wan: the guard pings the gateway, damps it and writes the verdict; keepalived tracks the file at the weight the script had
		add("track_file dmz_wan {",
			fmt.Sprintf("    file %q", paths.HAWanFile),
			fmt.Sprintf("    weight %d", kaWanCheckW),
			"    init_file 0             # no file yet = the uplink is trusted: dmz-ha-guard writes 1 when the damped gateway is down",
			"}",
			"")
	}
	if shared {
		script = kaWanCheck
		trackScript = true
	} else if !wanFile && m.Wan.Mode == "gateway" && m.Wan.Gateway != nil {
		script = fmt.Sprintf("/usr/bin/ping -c 1 -W 1 -I %s %s", m.Wan.Name, m.Wan.Gateway)
		trackScript = true
	}
	if trackScript {
		add("vrrp_script dmz_wan_check {",
			fmt.Sprintf("    script %q", script),
			"    interval 2", "    timeout 3", fmt.Sprintf("    fall %d", m.Ha.WanFall()), "    rise 2", // fall: ha.wan_check.fall, Q-HA-34
			fmt.Sprintf("    weight %d", kaWanCheckW),
			"}", "")
	}
	guardAlive := shared && ha.WitnessLease != nil // R-HA-43: only a pair with a lease witness; every other pair renders what it did
	if guardAlive {
		add("vrrp_script dmz_guard_alive {",
			fmt.Sprintf("    script %q", GuardAliveScript),
			"    interval 2", "    timeout 3", "    fall 2", "    rise 1", // no weight: a failing check is FAULT (the node stops being MASTER)
			"}", "")
	}
	state := "BACKUP"
	if preferMaster {
		state = "MASTER"
	}
	add("vrrp_instance DMZ {",
		"    state "+state,
		"    interface "+ha.Link.Name,
		fmt.Sprintf("    virtual_router_id %d", ha.Vrid),
		fmt.Sprintf("    priority %d", kaPrio(ha.Role)),
		"    advert_int 1")
	if !ha.Preempt || shared {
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
	for _, v := range kaVips(m) {
		add(fmt.Sprintf("        %s dev %s", v.cidr, v.dev))
	}
	// R-HA-5: priority by role; a tracked interface down puts the node in FAULT
	second := m.Wan.Name
	if shared {
		second = ha.Shared.Underlay // the shared device is absent on the standby
	}
	add("    }",
		"    track_interface {",
		"        "+m.Lan0().Name,
		"        "+second)
	for _, z := range m.Lans[1:] { // R-HA-19: a zone whose NIC fails demotes the node
		add("        " + z.Name)
	}
	add("    }")
	if trackScript || guardAlive {
		add("    track_script {")
		if trackScript {
			add("        dmz_wan_check")
		}
		if guardAlive {
			add("        dmz_guard_alive")
		}
		add("    }")
	}
	add("    track_file {", "        dmz_maint", "        dmz_held")
	if kaGuarded(m) {
		add("        dmz_hold")
	}
	if wanFile {
		add("        dmz_wan")
	}
	add("    }",
		fmt.Sprintf("    notify_master \"%s MASTER\"", kaNotify),
		fmt.Sprintf("    notify_backup \"%s BACKUP\"", kaNotify),
		fmt.Sprintf("    notify_fault \"%s FAULT\"", kaNotify),
		fmt.Sprintf("    notify_stop \"%s STOP\"", kaNotify),
		"}")
	return strings.Join(l, "\n") + "\n"
}

// kaV6Actions returns the shell lines run on MASTER and on BACKUP/FAULT/STOP for the IPv6 pieces that follow the VRRP state (R-HA, R-V6).
func kaV6Actions(m *model.Model) (up, down []string) {
	var t *model.Tunnel6
	if m.Wan.IPv6 != nil && m.Wan.IPv6.Mode == "tunnel" {
		t = m.Wan.IPv6.Tunnel
	}
	ra := false
	for _, l := range m.Lans {
		if l.IPv6 == nil {
			continue
		}
		if l.IPv6.Vip != nil {
			vip := l.IPv6.Vip.String()
			up = append(up, fmt.Sprintf(`ip -6 addr replace %s dev %s nodad || log "cannot add the IPv6 gateway address %s on %s"`, vip, l.Name, vip, l.Name))
			down = append(down, fmt.Sprintf("ip -6 addr del %s dev %s 2>/dev/null", vip, l.Name))
		}
		if l.IPv6.Ra {
			ra = true
		}
	}
	if t != nil {
		tun := m.Wan.TunnelName()
		up = append(up, fmt.Sprintf(`ip link set %s up || log "cannot bring %s up"`, tun, tun))
		if t.Update != nil {
			down = append(down, fmt.Sprintf("systemctl --no-block stop %s 2>/dev/null", kaTimerName))
		}
		down = append(down, fmt.Sprintf("ip link set %s down 2>/dev/null", tun))
		if t.Update != nil {
			up = append(up, fmt.Sprintf(`systemctl --no-block start %s || log "cannot start %s"`, kaTimerName, kaTimerName))
			up = append(up, "( /usr/bin/dmzctl ipv6 tunnel update >/dev/null 2>&1 & )     # the tunnel broker learns where the tunnel ends now")
		}
	}
	if ra {
		up = append(up, fmt.Sprintf(`systemctl --no-block restart %s || log "cannot start radvd"`, kaRadvdUnit))
		down = append([]string{fmt.Sprintf("systemctl --no-block stop %s 2>/dev/null", kaRadvdUnit)}, down...)
	}
	return up, down
}

func kaNotifyScript(m *model.Model) string {
	if m.Ha.IsSplit() {
		return kaSplitNotifyScript(m) // R-SPLIT-4, R-SPLIT-7
	}
	up, down := kaV6Actions(m)
	gate, v6, wan := "", "", ""
	if m.UsesBird() || (m.Routing != nil && m.Routing.BGP != nil) { // R-RTG-8: the role file follows the VRRP state (rig run 475: without the call a promoted standby kept its prepend)
		gate = fmt.Sprintf("[ -x %s ] && %s\n", kaBirdGate, kaBirdGate)
	}
	if len(up) > 0 || len(down) > 0 {
		v6 = fmt.Sprintf("[ -x %s ] && %s \"$STATE\"\n", kaIPv6, kaIPv6)
	}
	vpn := ""
	for _, ns := range m.HASiteNamespaces() { // Q-HA-6: the site peers follow the VRRP state; dmz-vpn reads the state file written above
		vpn += fmt.Sprintf("systemctl --no-block reload dmz-vpn@%s.service 2>/dev/null || log \"cannot reload dmz-vpn@%s\"\n", ns, ns)
	}
	if m.IPsecGated() { // R-IPSEC-14, R-IPSEC-15: charon runs on the node that holds the tunnels' local address and nowhere else: the role starts and stops it, after the WAN pivot above
		vpn += "case \"$STATE\" in\nMASTER) systemctl --no-block start strongswan.service || log \"cannot start strongswan\" ;;\n" +
			"*) systemctl --no-block stop strongswan.service 2>/dev/null || true ;;\nesac\ntm ipsec\n"
	}
	if m.Ha.Shared != nil {
		if gate != "" { // R-RTG-8: off MASTER the pivot can wait out its rate limit and systemd kills this script once keepalived has stopped (rig SA run 585): the gate goes first there
			wan = fmt.Sprintf("if [ \"$STATE\" != MASTER ]; then %s; fi     # the role file must follow a STOP before the slow pivot (it may be killed)\n", strings.TrimSuffix(gate, "\n"))
			gate = "if [ \"$STATE\" = MASTER ]; then " + strings.TrimSuffix(gate, "\n") + "; fi\n"
		}
		wan += fmt.Sprintf("[ -x %s ] && %s \"$STATE\"     # the WAN pivot first: it is what the outage is measured on\n", kaWanSh, kaWanSh)
	}
	heal := ""
	if len(m.LanNatNets()) > 0 { // R-NAT-9: the commit carries the peer's entries as they were, an entry without NAT included (report-84): it goes now
		// the output is kept: a failing heal said nothing in the journal and the rig1-hostb failures of 2026-12-04 had no cause (R-NAT-9)
		heal = `    out=$(/usr/bin/dmzctl conn nat-heal --why "VRRP MASTER, after the commit" 2>&1) || log "dmzctl conn nat-heal failed (R-NAT-9): $(printf %s "$out" | head -c 300)"` + "\n    tm heal\n" // Q-HA-47: the heal's own mark, so the steps line splits it from the cache steps
	}
	if m.Wan.Shaping != nil { // R-HA-40: only the active node shapes the WAN; the standby's qdiscs and IFB device go
		wan += fmt.Sprintf("if [ -x %s ]; then %s role \"$STATE\" || log \"WAN shaping: role change failed\"; fi\n", paths.ShapingScript, paths.ShapingScript)
	}
	return `#!/bin/sh
# dmzd. keepalived notify hook: notify.sh MASTER|BACKUP|FAULT|STOP
# Records the VRRP state for ` + "`dmzctl ha status`" + `, drives conntrackd (as in the
# conntrack-tools primary-backup.sh example) and gates BIRD announcements.
STATE="${1:-}"
CT="` + sbin(m, "conntrackd") + ` -C /etc/conntrackd/conntrackd.conf"
` + haLogFn + `
# R-HA-48: where the time of a pivot goes. tm reads /proc/uptime (a shell builtin read, no fork, 10 ms resolution) and steps writes one journal line with every mark as
# milliseconds after the first; the awk runs after the hot path. The same uptime clock in notify.sh and wan.sh lines up the two.
tm() { read tu _ < /proc/uptime; TL="$TL $1=$tu"; }
steps() { log "notify $STATE steps (ms after start, uptime ${TL# *=}):$(echo "$TL" | awk '{ for (i = 1; i <= NF; i++) { split($i, b, "="); if (i == 1) t = b[2]; printf " %s=+%d", b[1], (b[2] - t) * 1000 } }')"; }
tm start
mkdir -p /run/dmz
PREV="$(cat ` + paths.HAStateFile + ` 2>/dev/null)"
echo "$STATE" > ` + paths.HAStateFile + `.$$ && mv -f ` + paths.HAStateFile + `.$$ ` + paths.HAStateFile + `
# Role history (R-HA-29): one JSON line per change, the cause inferred (keepalived passes only the state); the last 100 lines are kept.
CAUSE=vrrp
case "$STATE" in FAULT) CAUSE=fault ;; STOP) CAUSE=stop ;; esac
[ "$(cat ` + paths.HAMaintFile + ` 2>/dev/null)" = 1 ] && CAUSE=maintenance
printf '{"ts":%s,"src":"ha","ev":"role","from":"%s","to":"%s","cause":"%s"}\n' "$(date +%s)" "${PREV:-none}" "$STATE" "$CAUSE" >> ` + paths.HAHistoryFile + `
tail -n 100 ` + paths.HAHistoryFile + ` > ` + paths.HAHistoryFile + `.$$ && mv -f ` + paths.HAHistoryFile + `.$$ ` + paths.HAHistoryFile + `
log "VRRP state: $STATE"
tm history
# R-HA-49 (Q-HA-59 A): the commit of the external cache runs beside the WAN pivot, so the peer's entries are in the kernel before the first packet of
# the new path and the commit adds nothing to the outage; the MASTER step below waits for it before the heal.
CTPID=
if [ "$STATE" = MASTER ]; then $CT -c & CTPID=$!; fi
` + wan + `tm wan
case "$STATE" in
MASTER)
    wait "$CTPID" || log "conntrackd -c (commit external cache) failed"
    tm commit
` + heal + `    $CT -f || log "conntrackd -f (flush caches) failed"
    $CT -R || log "conntrackd -R (resync internal cache) failed"
    $CT -B || log "conntrackd -B (bulk update to peer) failed"
    ;;
BACKUP)
    $CT -t || log "conntrackd -t (shorten kernel timers) failed"
    $CT -n || log "conntrackd -n (request resync) failed"
    ;;
FAULT)
    $CT -t || log "conntrackd -t (shorten kernel timers) failed"
    ;;
esac
tm conntrackd
` + v6 + vpn + `tm done
steps
` + gate + `exit 0
`
}

// R-HA-11, R-V6-12: ipv6.sh makes the IPv6 pieces follow the VRRP state
func kaIPv6Script(m *model.Model) string {
	up, down := kaV6Actions(m)
	ind := func(l []string) string {
		s := ""
		for _, x := range l {
			s += "    " + x + "\n"
		}
		return s
	}
	return `#!/bin/sh
# dmzd. The IPv6 pieces of an HA pair follow the VRRP state: ipv6.sh MASTER|BACKUP|FAULT|STOP
# (SPEC 9.3 R-3.7, 9.4 R-4.6). Safe to run again for the state the node is already in.
` + haLogFn + `
case "${1:-}" in
MASTER)
` + ind(up) + `    ;;
BACKUP|FAULT|STOP)
` + ind(down) + `    ;;
esac
exit 0
`
}

// haLogFn is the HA scripts' log (R-HA-56, Q-HA-53): a line appended to the tmpfs log file, which never blocks; dmzd copies it into the journal
// and a shipper reads the file itself. logger(1) blocks once journald stops reading, and with it the failover step after it.
const haLogFn = `log() { printf 'dmz-ha: %s\n' "$*" >> ` + paths.HALogFile + ` 2>/dev/null; } # R-HA-56: never the journal directly (Q-HA-53)`

// kaExec is keepalived's command line (R-HA-7, Q-HA-53): the console log only (-l), no syslog (-G), no -D; with the unit's StandardOutput it
// goes to the tmpfs log file. It replaces the distro's ExecStart, so KEEPALIVED_OPTIONS in /etc/sysconfig/keepalived is not read.
//
// R-HA-58: keepalived and the scripts it runs have a fixed PATH (the one the guard looks the pinned programs up in) and the C locale, so a shell
// and its programs read no locale file from the disk.
// The TZ is time.tz or UTC0: a POSIX rule, so date and keepalived's log read no zone file.
func kaExec(m *model.Model) string {
	return "ExecStart=\nExecStart=/usr/sbin/keepalived --dont-fork -G -l\nStandardOutput=append:" + paths.HALogFile + "\nStandardError=inherit\n" +
		"Environment=PATH=" + paths.HAScriptPATH + " LC_ALL=C TZ=" + m.TZ() + " DMZ_JOURNAL_SPOOL=1\n" // the failover's journal lines go to /run (Q-HA-57)
}

// R-HA-7: the keepalived drop-in
func kaDropinText(m *model.Model) string {
	if vipGuarded(m) { // Q-HA-18, R-HA-33: the guard is the authority of a VIP pair too, so it is up first (hold file)
		return "[Unit]\n" +
			"Wants=conntrackd.service dmz-ha-guard.service\n" +
			"After=conntrackd.service dmz-ha-guard.service network-online.target\n" +
			"\n" +
			"[Service]\n" +
			"ExecStartPre=/usr/bin/mkdir -p /run/dmz\n" + kaExec(m)
	}
	if m.Ha.Shared != nil { // the guard is up first (hold file)
		return "[Unit]\n" +
			"Wants=conntrackd.service dmz-ha-guard.service\n" +
			"After=conntrackd.service dmz-ha-guard.service network-online.target\n" +
			"\n" +
			"[Service]\n" +
			"ExecStartPre=/usr/bin/mkdir -p /run/dmz\n" +
			"ExecStopPost=-" + kaWanSh + " STOP\n" + kaExec(m)
	}
	return "[Unit]\n" +
		"Wants=conntrackd.service\n" +
		"After=conntrackd.service network-online.target\n" +
		"\n" +
		"[Service]\n" +
		"ExecStartPre=/usr/bin/mkdir -p /run/dmz\n" + kaExec(m)
}

// renderKeepalived is R-HA-1 to R-HA-4 (keepalived, notify scripts, drop-in).
func renderKeepalived(m *model.Model, p *plan.Plan) {
	own := func() { p.Own(kaConf, kaHaDir+"/*", "/etc/systemd/system/keepalived.service.d/dmz-*.conf") }
	if m.Ha == nil {
		own()
		p.AddService("keepalived.service", "ha", false, "stopped")
		return
	}
	if splitGuarded(m) { // R-SPLIT-11: the guard elects; keepalived is not installed, not rendered, and stopped. The notify chain stays (R-ELECT-19).
		p.AddPackage("conntrack-tools")
		own()
		p.AddFile(kaNotify, kaNotifyScript(m), plan.Mode(0o755), plan.Component("ha"))
		p.AddService("keepalived.service", "ha", false, "stopped")
		return
	}
	shared := m.Ha.Shared != nil
	p.AddPackage("keepalived", "conntrack-tools")
	own()
	h := "restart keepalived"
	if shared {
		h = "reload keepalived" // a reload keeps the VRRP state; a restart would drop the WAN of the active node
	}
	p.AddFile(kaConf, kaConfText(m), plan.Mode(0o600), plan.Secret(), plan.Component("ha"), plan.Notify(h), plan.Validate("keepalived -t -f %s"))
	p.AddFile(kaNotify, kaNotifyScript(m), plan.Mode(0o755), plan.Component("ha"))
	if up, down := kaV6Actions(m); len(up) > 0 || len(down) > 0 {
		p.AddFile(kaIPv6, kaIPv6Script(m), plan.Mode(0o755), plan.Component("ha"))
	}
	n := []string{"daemon-reload", "restart keepalived"}
	if shared {
		n = []string{"daemon-reload"}
	}
	p.AddFile(kaDropin, kaDropinText(m), plan.Component("ha"), plan.Notify(n...))
	p.AddService("keepalived.service", "ha", true, "started")
}
