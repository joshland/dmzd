// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("conntrackd", renderConntrackd) }

const (
	ctConf   = paths.ConntrackdConf
	ctDropin = "/etc/systemd/system/conntrackd.service.d/dmz-ha.conf"
	ctPort   = 3780
	ctRole   = paths.ConntrackdRole // R-HA-35: the start-time role step (owned through /usr/lib/dmz/ha/*, R-HA-3)
	// ctRoleWait is how many half-second tries the role step gives conntrackd's control socket before it gives up (10 s): bounded, so a slow start never
	// holds conntrackd's start (and keepalived, ordered after it) for long.
	ctRoleWait = 20
)

// ctRoleScript is R-HA-35: conntrackd's start-time role step. keepalived drives conntrackd only on a VRRP transition (notify.sh, R-HA-9), so a conntrackd that
// starts at any other moment (an apply that restarts it, a late start at boot, a restart by hand) would hold none of the peer's idle flows (report-81). The
// step reads the VRRP state, waits a bounded time for the control socket, and asks for what the notify script asks for on that state: a resync from the
// peer on BACKUP, a resync with the kernel and a bulk send on MASTER. It never fails (ExecStartPost=-, best effort): a peer that is down cannot hold the start.
// `dmzctl ha resync` runs it by hand with --print, which also prints each line it logs.
func ctRoleScript(m *model.Model) string {
	return fmt.Sprintf(`#!/bin/sh
# dmzd. conntrackd's start-time role step (R-HA-35): ExecStartPost of conntrackd.service, and `+"`dmzctl ha resync`"+` (--print).
# keepalived's notify.sh drives conntrackd on a VRRP transition only; a conntrackd that (re)starts at any
# other moment asks here for what notify.sh asks for in the current state, so idle flows are not lost.
CT="%[5]s -C %[1]s"
PRINT=
[ "${1:-}" = --print ] && PRINT=1
say() {
    logger -t dmz-ha "$1"
    [ -n "$PRINT" ] && echo "$1"
    return 0
}
STATE="$(cat %[2]s 2>/dev/null)"
case "$STATE" in
MASTER|BACKUP) ;;
*)
    say "conntrackd role step: VRRP state ${STATE:-unknown}, nothing to do (keepalived's notify drives conntrackd at its next transition)"
    exit 0
    ;;
esac
i=0
until $CT -s >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge %[3]d ]; then
        say "conntrackd role step: the control socket did not answer within %[4]d s; no resync (run dmzctl ha resync)"
        exit 0
    fi
    sleep 0.5
done
case "$STATE" in
MASTER)
    if $CT -R; then say "conntrackd role step: MASTER, conntrackd -R (resync internal cache)"; else say "conntrackd -R (resync internal cache) failed"; fi
    if $CT -B; then say "conntrackd role step: MASTER, conntrackd -B (bulk update to peer)"; else say "conntrackd -B (bulk update to peer) failed"; fi
    ;;
BACKUP)
    if $CT -n; then say "conntrackd role step: BACKUP, conntrackd -n (request resync)"; else say "conntrackd -n (request resync) failed"; fi
    ;;
esac
exit 0
`, ctConf, paths.HAStateFile, ctRoleWait, ctRoleWait/2, sbin(m, "conntrackd"))
}

// R-HA-12: conntrackd.conf, FTFW over UDP
func ctConfText(m *model.Model) string {
	ha := m.Ha
	set := map[string]bool{"127.0.0.1": true}
	set[ha.Link.Addr.Addr.String()] = true
	set[ha.Peer.String()] = true
	if !m.SplitLive() { // R-SPLIT-12: a split zone's Addr is its network, no node address
		set[m.Lan0().Addr.Addr.String()] = true
	}
	set[ha.VipLan.Addr.String()] = true
	// The peer's own LAN address too (R-HA-12, report-111): its traffic through this node (R-SW-35) is an entry the peer's kernel must never hold, because with no
	// external cache (Q-HA-47 1B) it is written into the table at once and rewrites the peer's own next packet to the shared WAN address.
	if peer := ha.PeerLanAddr; peer.IsValid() {
		set[peer.String()] = true
	} else if ha.Shared != nil && ha.Shared.PeerLan.IsValid() {
		set[ha.Shared.PeerLan.String()] = true
	}
	if m.Wan.Addr != nil && !m.SplitLive() {
		set[m.Wan.Addr.Addr.String()] = true
	}
	if ha.VipWan != nil {
		set[ha.VipWan.Addr.String()] = true
	}
	for _, s := range m.Lan0().Secondary {
		set[s.Addr.String()] = true
	}
	for _, z := range m.Lans[1:] { // R-HA-19: the node's own and the shared addresses of every zone after the first
		if !m.SplitLive() {
			set[z.Addr.Addr.String()] = true
		}
		for _, s := range z.Secondary {
			set[s.Addr.String()] = true
		}
		for _, v := range ha.VipZones[z.Name] {
			set[v.Addr.String()] = true
		}
	}
	for _, s := range m.Wan.Secondary {
		set[s.Addr.String()] = true
	}
	for _, v := range ha.VipSecondary {
		set[v.Addr.String()] = true
	}
	keys := func(s map[string]bool) []string {
		var o []string
		for k := range s {
			o = append(o, k)
		}
		sort.Strings(o)
		return o
	}
	var lines []string
	for _, a := range keys(set) {
		lines = append(lines, "        IPv4_address "+a)
	}
	addrs := strings.Join(lines, "\n")
	// R-V6: the IPv6 addresses the firewall owns are not replicated
	ign6 := map[string]bool{}
	for _, l := range m.Lans {
		if l.IPv6 != nil {
			ign6[l.IPv6.Addr.Addr.String()] = true
			if l.IPv6.Vip != nil {
				ign6[l.IPv6.Vip.Addr.String()] = true
			}
		}
	}
	if m.Wan.IPv6 != nil && m.Wan.IPv6.Mode == "tunnel" {
		ign6[m.Wan.IPv6.Tunnel.Client.Addr.String()] = true
	}
	if o := ha.Overlay; o.Active() { // the sync's own addresses are never replicated
		ign6[o.Self.String()], ign6[o.Peer.String()] = true, true
	}
	if len(ign6) > 0 {
		var l6 []string
		for _, a := range keys(ign6) {
			// R-V6-10: the LAN v6 addresses are ignored
			l6 = append(l6, "        IPv6_address "+a)
		}
		addrs += "\n" + strings.Join(l6, "\n")
	}
	protos := "TCP\n            UDP\n            ICMP"
	if m.IPv6On() {
		protos += "\n            IPv6-ICMP"
	}
	// R-SW-43, Q-HA-28 (Z): the inner addresses of the overlay once it is active (conntrackd's own IPv6 syntax), the HA address until then.
	bind, iface := fmt.Sprintf("IPv4_address %s\n        IPv4_Destination_Address %s", ha.Link.Addr.Addr, ha.Peer), ha.Link.Name
	if o := ha.Overlay; o.Active() {
		bind, iface = fmt.Sprintf("IPv6_address %s\n        IPv6_Destination_Address %s", o.Self, o.Peer), o.Iface
	}
	// R-HA-12 (Q-HA-59 A): a VIP or shared-WAN pair keeps the external cache; the standby holds the peer's entries in userspace and the MASTER step
	// commits them (R-HA-49). Without it the standby echoed every flow back and the active node lost live NAT entries (report-136). A split-ha pair has
	// no single active node: both send, and each kernel table holds the other's flows (R-SPLIT-7).
	cache := ""
	if m.Ha.IsSplit() {
		cache = "        DisableExternalCache on\n"
	}
	return fmt.Sprintf(`# dmzd from /etc/dmz/gateway.yml - do not edit.
Sync {
    Mode FTFW {
%[6]s    }
    UDP {
        %[1]s
        Port %[2]d
        Interface %[3]s
        SndSocketBuffer 1249280
        RcvSocketBuffer 1249280
        Checksum on
    }
}

General {
    Nice -1
    HashSize 32768
    HashLimit 131072
    LogFile off
    Syslog on
    LockFile /var/lock/conntrack.lock
    UNIX {
        Path /var/run/conntrackd.ctl
        Backlog 20
    }
    NetlinkBufferSize 2097152
    NetlinkBufferSizeMaxGrowth 8388608
    Filter From Userspace {
        Protocol Accept {
            %[4]s
        }
        Address Ignore {
%[5]s
        }
    }
}
`, bind, ctPort, iface, protos, addrs, cache)
}

// renderConntrackd is R-HA conntrackd state sync: FTFW over the HA link.
func renderConntrackd(m *model.Model, p *plan.Plan) {
	if m.Ha == nil {
		p.Own(ctConf, ctDropin)
		p.AddService("conntrackd.service", "ha", false, "stopped")
		return
	}
	p.AddPackage("conntrack-tools")
	p.Own(ctConf, ctDropin)
	p.AddFile(ctConf, ctConfText(m), plan.Component("ha"), plan.Notify("restart conntrackd"))
	p.AddFile(ctRole, ctRoleScript(m), plan.Mode(0o755), plan.Component("ha"))
	// R-HA-13: the conntrackd drop-in reads the rendered config
	p.AddFile(ctDropin, conntrackdDropinText(m),
		plan.Component("ha"), plan.Notify("daemon-reload", "restart conntrackd"))
	p.AddService("conntrackd.service", "ha", true, "started")
}
