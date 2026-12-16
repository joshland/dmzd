// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"slices"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-HA-58 (Q-HA-55 C): the list of every file a VRRP transition runs, which the guard keeps in memory so that the failover's scripts run with a
// cold page cache and a hung disk. An absolute path is a script, a program the scripts start by its path, or a file they read; a bare name is a
// program they start by name, which the guard finds in paths.HAScriptPATH as the shell does. The guard adds each script's interpreter and each
// program's loader and libraries itself. TestHAPin_RHA58_ListsEveryProgramTheScriptsStart reads every rendered script and fails on a command
// that is neither here nor a shell builtin: a missing name is the same stall as no pinning. An entry "?/path" is a file the scripts may look for
// and not find (the zone file of the failover's TZ): held when it exists, a name kept warm when not.

// haPinBase is what notify.sh runs on every pair: its own lines (the state file, the role history, the step times) and conntrackd's client.
// "?/var/run/conntrackd.ctl": conntrackd -C connects to its control socket, a path through the /var/run link (V27: a BACKUP notify's
// conntrackd waited in the lookup on the hung disk).
var haPinBase = []string{kaNotify, paths.ConntrackdConf, "?/var/run/conntrackd.ctl", "awk", "cat", "date", "mkdir", "mv", "tail"}

// haPinList is the list for a pair whose guard runs (vipGuarded, or a shared WAN); the split guard is not pinned yet (R-SPLIT-11 gap).
func haPinList(m *model.Model) []string {
	l := append(slices.Clone(haPinBase), sbin(m, "conntrackd"))
	add := func(s ...string) { l = append(l, s...) }
	if len(m.LanNatNets()) > 0 { // R-NAT-9: the MASTER step's heal; dmzctl starts conntrack and ip by name with the script's PATH
		add("/usr/bin/dmzctl", "?"+paths.JournalMarker, "conntrack", "ip", "head") // every dmzctl looks for the journal marker (V27: nat-heal waited there)
	}
	if len(m.HASiteNamespaces()) > 0 || m.IPsecGated() { // Q-HA-6, R-IPSEC-14: the VPN follows the role through systemd
		add("systemctl")
	}
	if up, down := kaV6Actions(m); len(up) > 0 || len(down) > 0 { // R-HA-11
		add(kaIPv6, "ip", "systemctl")
		if t := m.Wan.IPv6; t != nil && t.Tunnel != nil && t.Tunnel.Update != nil {
			add("/usr/bin/dmzctl", "?"+paths.JournalMarker)
		}
	}
	if m.UsesBird() || (m.Routing != nil && m.Routing.BGP != nil) { // R-RTG-8, R-BGP-8
		add(kaBirdGate, "birdc", "cat")
	}
	if m.Wan.Shaping != nil { // R-HA-40
		add(paths.ShapingScript, "ip", "tc", "systemctl", "cat")
	}
	if m.Ha.Shared != nil { // 11.6: the WAN pivot, the DHCP client it starts with its hook, keepalived's WAN check
		add(kaWanSh, sharedwanCheck, sharedwanHook, paths.DhcpcdConf, sbin(m, "dhcpcd"), "/usr/bin/arping", sbin(m, "conntrack"), "/usr/bin/ping",
			"ip", "sed", "head", "sysctl", "sleep", "tr", "ping", "pkill", "flock", "rm", "cp", "setsid", "resolvectl")
		if m.Time != nil { // R-TIME-11: the pivot sets the time sources by role (in the background)
			add(timeRoleScript, "chronyc", "chmod")
		}
		if m.Ha.WitnessLease != nil { // R-HA-43: keepalived's dead-man check of the guard
			add(GuardAliveScript, "stat")
		}
	}
	add(haPinTZ(m.TZ())...)
	slices.Sort(l)
	return slices.Compact(l)
}

// haPinTZ is every zone file a failover program looks for under the failover's TZ (R-HA-58). glibc tries the value as a file under
// /usr/share/zoneinfo first, a POSIX rule (UTC0) included, and parses the rule only when there is none. Go (dmzctl) tries it in each of its
// zone directories (time.platformZoneSources) and falls back to UTC (V27: dmzctl waited on /usr/lib/locale/TZ/UTC0). "?" marks an entry
// the guard looks up every second and holds when it is a file.
func haPinTZ(tz string) []string {
	f := strings.TrimPrefix(tz, ":")
	if f == "" {
		return nil
	}
	if strings.HasPrefix(f, "/") {
		return []string{"?" + f}
	}
	out := []string{"?/usr/share/zoneinfo/" + f}
	if f != "UTC" { // Go takes "UTC" as UTC without a lookup
		for _, d := range []string{"/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo/"} {
			out = append(out, "?"+d+f)
		}
	}
	return out
}

// haPinText is the rendered list.
func haPinText(m *model.Model) string {
	return "# dmzd (R-HA-58, Q-HA-55): every file a VRRP transition runs. dmz-ha-guard keeps each in memory with the interpreter, loader and\n" +
		"# libraries it needs; a bare name is a program found in " + paths.HAScriptPATH + ", as the scripts find it; ?/path is held when it exists.\n" +
		strings.Join(haPinList(m), "\n") + "\n"
}

// renderHAPin adds the list beside the guard's settings; a change reloads the guard, which pins anew.
func renderHAPin(m *model.Model, p *plan.Plan) {
	p.Own(paths.HAPinList)
	p.AddFile(paths.HAPinList, haPinText(m), plan.Component("ha"), plan.Notify("reload dmz-ha-guard"))
}
