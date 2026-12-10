// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("tunnel6", renderTunnel6) }

const (
	tunnel6UpdateConf = "/etc/dmz/he-update.json"
	tunnel6Service    = "/etc/systemd/system/dmz-he-update.service"
	tunnel6Timer      = "/etc/systemd/system/dmz-he-update.timer"
	tunnel6TimerName  = "dmz-he-update.timer"
)

// tunnel6Local is what Local= of the tunnel is: the configured address, the WAN's static address, or any (R-V6 6in4).
// R-HE-2
func tunnel6Local(m *model.Model) string {
	t := m.Wan.IPv6.Tunnel
	if t.Local != nil {
		return t.Local.String()
	}
	if m.Wan.Addr != nil {
		return m.Wan.Addr.Addr.String()
	}
	return "any"
}

// R-HE-1: 05-dmz-tunnel-he-<wan>.netdev
func tunnel6Netdev(m *model.Model) string {
	t, name := m.Wan.IPv6.Tunnel, m.Wan.TunnelName()
	return fmt.Sprintf("# dmzd (6in4 tunnel %s).\n[NetDev]\nName=%s\nKind=sit\nMTUBytes=%d\n\n"+
		"[Tunnel]\nMode=ip6ip\nIndependent=yes\nLocal=%s\nRemote=%s\nTTL=%d\n", t.Type, name, t.MTU, tunnel6Local(m), t.Server, t.TTL)
}

// R-HE-3: 10-dmz-tunnel-he-<wan>.network
func tunnel6Network(m *model.Model) string {
	t, name := m.Wan.IPv6.Tunnel, m.Wan.TunnelName()
	manual := ""
	if m.Ha != nil { // only the node holding the shared WAN address has the tunnel up
		manual = "ActivationPolicy=manual\n"
	}
	return fmt.Sprintf("# dmzd (6in4 tunnel %s).\n[Match]\nName=%s\n\n", t.Type, name) +
		fmt.Sprintf("[Network]\nAddress=%s\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n\n", t.Client) +
		fmt.Sprintf("[Route]\nDestination=::/0\nGateway=%s\nGatewayOnLink=yes\n\n[Link]\nRequiredForOnline=no\n%s", t.Server6, manual)
}

// tunnel6Quote is Python's json.dumps string form (ensure_ascii).
func tunnel6Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (r > 0x7e && r < 0x10000):
			fmt.Fprintf(&b, `\u%04x`, r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// R-HE-5: he-update.json, no secrets
func tunnel6UpdateJSON(m *model.Model) string {
	t := m.Wan.IPv6.Tunnel
	u := t.Update
	kv := [][2]string{
		{"tunnel_id", tunnel6Quote(u.TunnelID)}, {"username", tunnel6Quote(u.Username)}, {"password_file", tunnel6Quote(u.PasswordFile)},
		{"url", tunnel6Quote(u.URL)}, {"device", tunnel6Quote(m.Wan.TunnelName())}, {"wan", tunnel6Quote(m.Wan.Name)},
		{"server", tunnel6Quote(t.Server.String())}, {"follow_wan", fmt.Sprint(t.Local == nil)},
		{"state", tunnel6Quote(paths.StateDir + "/he-update.json")},
	}
	var b strings.Builder
	b.WriteString("{\n")
	for i, e := range kv {
		b.WriteString("  " + tunnel6Quote(e[0]) + ": " + e[1])
		if i < len(kv)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("}\n")
	return b.String()
}

// tunnel6Unit is the update job for the broker password file passwordFile: without the file the job is skipped, not failed (R-HE-5, report-119:
// a secret left for later is a warning, R-APPLY-63, and a failed unit at boot is the critical AL-BOOT-4).
func tunnel6Unit(passwordFile string) string {
	return fmt.Sprintf(tunnel6UnitFmt, passwordFile)
}

const tunnel6UnitFmt = `# dmzd: tell the tunnel broker our IPv4 address when it changed
[Unit]
Description=dmz 6in4 tunnel broker update
After=network-online.target systemd-networkd.service
ConditionPathExists=%s

[Service]
Type=oneshot
ExecStart=/usr/bin/dmzctl ipv6 tunnel update --if-changed
# SR-027: a network client that parses a remote answer, as root: confine it to reading the config and writing its state file
NoNewPrivileges=yes
# report-62: CAP_NET_ADMIN only, for "ip tunnel change <dev> local <ip>" when the tunnel follows the WAN address
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
StateDirectory=dmz
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
`

const tunnel6TimerUnit = `# dmzd
[Unit]
Description=dmz 6in4 tunnel broker update, every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
AccuracySec=10s

[Install]
WantedBy=timers.target
`

// renderTunnel6: the 6in4 tunnel device and its broker update job (R-V6 6in4, R-4.4, Q-V6-2).
func renderTunnel6(m *model.Model, p *plan.Plan) {
	p.Own(tunnel6UpdateConf, tunnel6Service, tunnel6Timer)
	v6 := m.Wan.IPv6
	if v6 == nil || v6.Mode != "tunnel" {
		return
	}
	name := m.Wan.TunnelName()
	p.AddFile(networkDir+"/05-dmz-tunnel-"+name+".netdev", tunnel6Netdev(m), plan.Component("network"), plan.Notify("reload networkd"))
	p.AddFile(networkDir+"/10-dmz-tunnel-"+name+".network", tunnel6Network(m), plan.Component("network"), plan.Notify("reload networkd"))
	if v6.Tunnel.Update != nil {
		p.AddFile(tunnel6UpdateConf, tunnel6UpdateJSON(m), plan.Component("network"))
		p.AddFile(tunnel6Service, tunnel6Unit(v6.Tunnel.Update.PasswordFile), plan.Component("network"), plan.Notify("daemon-reload"))
		p.AddFile(tunnel6Timer, tunnel6TimerUnit, plan.Component("network"), plan.Notify("daemon-reload"))
		if m.Ha != nil {
			p.AddService(tunnel6TimerName, "network", false, "") // ipv6.sh starts and stops it with the VRRP state; an apply leaves the run state alone (Q-V6-2)
		} else {
			p.AddService(tunnel6TimerName, "network", true, "started")
		}
	}
}
