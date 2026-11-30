// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("ddns", renderDDNS) }

const (
	ddnsService   = "/etc/systemd/system/dmz-ddns-update.service"
	ddnsTimer     = "/etc/systemd/system/dmz-ddns-update.timer"
	ddnsTimerName = "dmz-ddns-update.timer"
	// DDNSNames is the names and their settings as the update sends them (never a secret). It exists so that an apply that changes them notifies
	// "update ddns" (Q-DNS-13, R-DNS-30); the update itself reads gateway.yml.
	DDNSNames = "/etc/dmz/ddns-names.json"
)

const ddnsUnit = `# dmzd: keep the ddns names of gateway.yml at the WAN address
[Unit]
Description=dmz dynamic DNS update
After=network-online.target systemd-networkd.service

[Service]
Type=oneshot
ExecStart=/usr/bin/dmzctl ddns update --if-changed
# SR-027: a network client that parses a remote answer, as root: confine it to reading the config and writing its state file
NoNewPrivileges=yes
CapabilityBoundingSet=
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

const ddnsTimerUnit = `# dmzd
[Unit]
Description=dmz dynamic DNS update, every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
AccuracySec=10s

[Install]
WantedBy=timers.target
`

// renderDDNS: the update job of the `ddns` names (R-DNS-25, Q-DNS-11). The timer runs on every node; on an HA pair the command does nothing on a node
// that is not MASTER (R-DNS-27), so no HA script starts or stops it. The files are owned quietly: a document without `ddns` renders exactly as before.
// With ddns.enabled: false nothing is installed, as without names (Q-DNS-13).
func renderDDNS(m *model.Model, p *plan.Plan) {
	p.OwnQuiet(ddnsService, ddnsTimer, DDNSNames)
	if !m.DDNSOn() {
		return
	}
	names, _ := json.MarshalIndent(m.DDNS, "", "  ")
	p.AddFile(DDNSNames, string(names)+"\n", plan.Component("network"), plan.Notify("update ddns"))
	p.AddFile(ddnsService, ddnsUnit, plan.Component("network"), plan.Notify("daemon-reload"))
	p.AddFile(ddnsTimer, ddnsTimerUnit, plan.Component("network"), plan.Notify("daemon-reload"))
	p.AddService(ddnsTimerName, "network", true, "started")
}
