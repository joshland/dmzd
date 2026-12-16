// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/leasezones"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// The lease-names daemon (R-DNSN-7): /etc/dmz/leased.json and the unit (Kea's run_script entry names the installed Zig binary, R-DNSN-13). All of it is for schema v2
// documents with a zone that has dns.register_leases; a v1 document renders none of it, so the goldens of the reference stay as they are.
const (
	leasedUnit    = "/etc/systemd/system/dmz-dnsnames.service"
	leasedService = "dmz-dnsnames.service"
	// leasedDnsdistDropin runs `dmzd dns-kick` after every start of dnsdist, a restart after a crash included (Q-DNS-6): dnsdist then holds no lease names until
	// the names daemon pushes them. A separate drop-in: the formula's dnsdist drop-in (dmz-logns.conf) stays byte for byte.
	leasedDnsdistDropin     = "/etc/systemd/system/dnsdist.service.d/dmz-names.conf"
	leasedDnsdistDropinText = "[Service]\nExecStartPost=-" + leasedBin + " dns-kick\n"
	leasedBin               = "/usr/bin/dmzd"
)

func init() { Register("leased", renderLeased) }

// leasedActive is true when the daemon, the hook entry and the unit are rendered (R-DNSN-7).
func leasedActive(m *model.Model) bool {
	return m.V2 && len(m.DhcpLans()) > 0 && leasezones.FromModel(m).Registers()
}

// leasedUnitText is dmz-dnsnames.service (R-DNSN-10: low priority and small). The daemon runs as root like dmzd (it reads Kea's control socket and dnsdist's console file); the hook
// reaches it through the socket, which is group kea.
func leasedUnitText(m *model.Model) string {
	return `[Unit]
Description=dmzd lease names for dnsdist (R-DNSN-1)
Wants=` + unit(m, "kea-dhcp4.service") + `
After=` + unit(m, "kea-dhcp4.service") + ` dnsdist.service

[Service]
Type=simple
ExecStart=` + leasedBin + ` dns-names
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
# Q-DNS-6: a small, low-priority daemon that never competes with the data path. Starting values, tuned after measuring its RSS on the rig.
Nice=10
CPUWeight=20
IOWeight=10
MemoryHigh=24M
MemoryMax=48M
Environment=GOMEMLIMIT=20MiB GOGC=50

[Install]
WantedBy=multi-user.target
`
}

// R-DNS-24: leased.json and the Kea run_script hook for zones that register lease names
func renderLeased(m *model.Model, p *plan.Plan) {
	if !m.V2 {
		return
	}
	p.Own(paths.LeasedJSON, leasedUnit, leasedDnsdistDropin)
	if !leasedActive(m) {
		p.AddService(leasedService, "dns", false, "stopped")
		return
	}
	p.AddFile(paths.LeasedJSON, leasezones.FromModel(m).JSON(), plan.Component("dns"), plan.Notify("reload dmz-dnsnames"))
	p.AddFile(leasedUnit, leasedUnitText(m), plan.Component("dns"), plan.Notify("daemon-reload", "restart dmz-dnsnames"))
	p.AddFile(leasedDnsdistDropin, leasedDnsdistDropinText, plan.Component("dns"), plan.Notify("daemon-reload"))
	p.AddService(leasedService, "dns", true, "started")
}
