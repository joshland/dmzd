// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// The time service (Q-TIME-1, docs/spec/time.md R-TIME-1 to R-TIME-12): chrony syncs the host and serves NTP to the served LAN zones.
// Schema 2 only (R-TIME-1); a schema 1 document renders nothing here.
const (
	chronyUnit       = "chronyd.service"
	chronyDropIn     = "/etc/systemd/system/chronyd.service.d/dmz-time.conf"
	timeDir          = "/etc/dmz/time"
	timeActive       = timeDir + "/active.sources"
	timeFollower     = timeDir + "/follower.sources"
	timeRoleScript   = "/usr/lib/dmz/time/role.sh"
	timeSourcesDir   = "/run/dmz/chrony-sources.d" // chrony's sourcedir in a shared-WAN pair; role.sh puts the file of the node's role in it
	chronyHeader     = "# dmzd from /etc/dmz/gateway.yml - do not edit.\n"
	chronyDriftFile  = "/var/lib/chrony/drift"
	chronyNTSDumpDir = "/var/lib/chrony"
)

func init() { Register("time", renderTime) }

// timeSourceLine is one chrony source directive: `server` or `pool`, `iburst`, and `nts` when asked (R-TIME-2).
func timeSourceLine(s model.TimeSource) string {
	kind := "server"
	if s.Pool {
		kind = "pool"
	}
	line := kind + " " + s.Host + " iburst"
	if s.NTS {
		line += " nts"
	}
	return line
}

func timeSourceLines(src []model.TimeSource) string {
	var b strings.Builder
	for _, s := range src {
		b.WriteString(timeSourceLine(s) + "\n")
	}
	return b.String()
}

// timeShared reports whether this node is half of a shared-WAN pair, whose standby has no WAN of its own and follows the active node (R-TIME-11).
func timeShared(m *model.Model) bool { return m.Ha != nil && m.Ha.Shared != nil }

// timeAllows are the `allow` networks: the networks of every served zone (R-TIME-5), and in a shared pair the peer's LAN address for the follower (R-TIME-12).
func timeAllows(m *model.Model) []string {
	var out []string
	served := false
	for _, l := range m.Lans {
		if !m.ServesTime(l) {
			continue
		}
		served = true
		for _, n := range m.ClientNets(l) { // R-DHCP-12, R-NAT-7
			out = append(out, n.String())
		}
	}
	if !served && timeShared(m) && m.Ha.Shared.PeerLan.IsValid() {
		out = append(out, netip.PrefixFrom(m.Ha.Shared.PeerLan, 32).String())
	}
	return out
}

// chronyBuild is /etc/chrony.conf, from the model (R-TIME-3).
func chronyBuild(m *model.Model) string {
	var b strings.Builder
	b.WriteString(chronyHeader)
	b.WriteString("# The host's clock is always managed (R-TIME-1); the upstream list is time.servers or the default (R-TIME-2).\n")
	nts := false
	for _, s := range m.Time.Servers {
		nts = nts || s.NTS
	}
	if timeShared(m) {
		b.WriteString("# Shared WAN: the active node uses the list, the standby follows the active node (R-TIME-11); role.sh keeps the file of the node's role in this directory.\n")
		fmt.Fprintf(&b, "sourcedir %s\n", timeSourcesDir)
	} else {
		b.WriteString(timeSourceLines(m.Time.Servers))
	}
	b.WriteString("driftfile " + chronyDriftFile + "\n")
	if nts {
		b.WriteString("ntsdumpdir " + chronyNTSDumpDir + "\n")
	}
	b.WriteString("makestep 1.0 3\nrtcsync\n")
	b.WriteString("# Without a source the node serves its own clock at a high stratum, and a node that follows it keeps the LAN consistent (R-TIME-4).\n")
	b.WriteString("local stratum 10 orphan\n")
	allows := timeAllows(m)
	if len(allows) == 0 {
		b.WriteString("# no zone is served: the NTP server port is closed (R-TIME-5)\nport 0\n")
	}
	for _, a := range allows {
		b.WriteString("allow " + a + "\n")
	}
	return b.String()
}

// timeRoleSh is the script that puts the sources of the node's role in chrony's sourcedir (R-TIME-11): `role.sh [MASTER|BACKUP|FAULT|STOP] [pivot]`.
// Without an argument it reads the VRRP state (chronyd's ExecStartPre); `pivot` is wan.sh's call, which also asks chrony for a burst once the WAN is back.
func timeRoleSh() string {
	return `#!/bin/sh
# dmzd: time sources of a shared-WAN node (R-TIME-11). The active node uses the configured list, the standby follows the active node.
# usage: role.sh [MASTER|BACKUP|FAULT|STOP] [pivot]
ROLE="${1:-}"
[ -n "$ROLE" ] || ROLE=$(cat ` + paths.HAStateFile + ` 2>/dev/null)
case "$ROLE" in MASTER) src=active ;; *) src=follower ;; esac
DIR=` + timeSourcesDir + `
mkdir -p "$DIR" || exit 0
cp ` + timeDir + `/$src.sources "$DIR/dmz.tmp.$$" 2>/dev/null && chmod 644 "$DIR/dmz.tmp.$$" && mv -f "$DIR/dmz.tmp.$$" "$DIR/dmz.sources"
# chronyd reads the directory when it starts; a running one is told to read it again
chronyc reload sources >/dev/null 2>&1
if [ "${2:-}" = pivot ] && [ "$src" = active ]; then
    sleep 20; chronyc burst 4/4 >/dev/null 2>&1
fi
exit 0
`
}

const timeDropIn = `# dmzd: a shared-WAN node sets its time sources by role before chronyd starts (R-TIME-11).
[Service]
ExecStartPre=` + timeRoleScript + `
`

// TimeRoleCall is the line wan.sh runs at a pivot of a shared-WAN pair (R-TIME-11); the script lives in the plan of this renderer.
func timeRoleCall(m *model.Model, state string) string {
	if m.Time == nil {
		return ""
	}
	return "    ( " + timeRoleScript + " " + state + " pivot >/dev/null 2>&1 & )    # time sources by role (R-TIME-11)\n"
}

// The system TZ (R-TIME-17; owner, 2026-12-11: "/etc/environment and /etc/systemd/system.conf.d/10-tz.conf", "Feel free to add a third file to
// profile.d"): every service gets TZ through systemd's DefaultEnvironment, every login through pam_env's /etc/environment, and a login shell
// whose pam stack has no pam_env (Arch's su) through profile.d; /etc/localtime is left as it is. systemd reads its manager
// configuration at boot, so a change reaches the services at the next reboot; keepalived has it in its own drop-in at once (R-HA-7).
const (
	tzSystemConf  = "/etc/systemd/system.conf.d/10-tz.conf"
	tzEnvironment = "/etc/environment"
	tzProfile     = "/etc/profile.d/10-tz.sh"
)

func renderTZ(m *model.Model, p *plan.Plan) {
	tz := m.TZ()
	p.Own(tzSystemConf, tzEnvironment, tzProfile)
	p.AddFile(tzSystemConf, "# "+tzSystemConf+"\n[Manager]\nDefaultEnvironment=TZ="+tz+"\n", plan.Component("time"))
	p.AddFile(tzEnvironment, "TZ="+tz+"\n", plan.Component("time"))
	p.AddFile(tzProfile, "# "+tzProfile+"\nexport TZ="+tz+"\n", plan.Component("time"))
}

// renderTime implements R-TIME-1 to R-TIME-5, R-TIME-11, R-TIME-12 and R-TIME-17.
func renderTime(m *model.Model, p *plan.Plan) {
	renderTZ(m, p)     // every node, schema 1 too (R-TIME-17)
	if m.Time == nil { // schema 1: no time configuration (R-TIME-1, a gap kept on purpose)
		return
	}
	p.Own(timeDir+"/*", "/usr/lib/dmz/time/*", dropin(m, chronyDropIn))
	p.AddPackage("chrony")
	p.AddFile(fam(m).ChronyFile(), chronyBuild(m), plan.Component("time"), plan.Notify("restart chrony")) // R-TIME-3: Debian reads /etc/chrony/chrony.conf
	if timeShared(m) {
		line := "server " + m.Ha.VipLan.Addr.String() + " iburst prefer\n" // the follower's one source is the LAN VIP: it is always the active node (R-TIME-11)
		p.AddFile(timeActive, chronyHeader+"# the active node: the configured list\n"+timeSourceLines(m.Time.Servers), plan.Component("time"), plan.Notify("restart chrony"))
		p.AddFile(timeFollower, chronyHeader+"# the standby: the active node, through the LAN VIP\n"+line, plan.Component("time"), plan.Notify("restart chrony"))
		p.AddFile(timeRoleScript, timeRoleSh(), plan.Component("time"), plan.Mode(0o755))
		p.AddFile(dropin(m, chronyDropIn), timeDropIn, plan.Component("time"), plan.Notify("daemon-reload", "restart chrony"))
	}
	if fam(m).AppArmor { // R-SEC-50
		p.AddFile(apparmorChrony, apparmorChronyText(), plan.Component("time"), plan.Mode(0o644), plan.Notify("reload apparmor", "restart chrony"))
	}
	p.AddService(unit(m, chronyUnit), "time", true, "started")
}
