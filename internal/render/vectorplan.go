// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("vector", renderVector) }

// R-LOG-15: with `logging.ship.loki` present, the apply writes Vector's configuration and a unit drop-in, asks for the `vector` package, and runs
// vector.service; without it, nothing of Vector is in the plan, and a configuration left by an earlier apply is stale: the apply removes it and
// stops vector.service (internal/apply, as for strongSwan, R-IPSEC-5). The paths are owned quietly, so a document without the key renders the
// same plan as before the key existed.
const (
	VectorConf    = "/etc/vector/dmz.toml"
	vectorDropIn  = "/etc/systemd/system/vector.service.d/dmz.conf"
	VectorService = "vector.service"
)

// vectorUnit runs Vector on dmzd's file only, at low priority, able to read the journal. The packaged unit's own config and pre-start validate
// are replaced: Vector validates the file itself at start, and a Loki that cannot be reached must never stop it (R-LOG-16).
const vectorUnit = "# " + vectorDropIn + " (dmzd, R-LOG-15)\n[Service]\n" +
	"SupplementaryGroups=systemd-journal\n" +
	"Nice=10\nCPUWeight=20\nIOSchedulingClass=idle\n" +
	"ExecStartPre=\n" +
	"ExecStart=\nExecStart=/usr/bin/vector --config-toml " + VectorConf + "\n"

// VectorOf is the typed Vector configuration of a model, or nil when it ships nothing.
func VectorOf(m *model.Model) *VectorConfig {
	if m.Logging == nil || m.Logging.Loki == nil {
		return nil
	}
	l := m.Logging.Loki
	c := &VectorConfig{URL: l.URL, CredentialsFile: l.CredentialsFile, Tenant: l.Tenant, Node: m.Hostname, Labels: l.Labels, BufferMB: int(l.BufferMB)}
	if m.Ha != nil {
		c.HARole = m.Ha.Role
		c.HALog = true // R-HA-56: keepalived's lines are in the HA log file
	}
	return c
}

func renderVector(m *model.Model, p *plan.Plan) {
	p.OwnQuiet(VectorConf, vectorDropIn)
	c := VectorOf(m)
	if c == nil {
		return
	}
	body, err := c.Render()
	if err != nil { // the validator refuses the same values first (R-LOG-13); a model built around it still renders nothing broken
		return
	}
	p.AddPackage("vector")
	p.AddFile(VectorConf, body, plan.Component("logging"), plan.Mode(0o644), plan.Notify("restart vector"))
	p.AddFile(vectorDropIn, vectorUnit, plan.Component("logging"), plan.Notify("daemon-reload", "restart vector"))
	p.AddService(VectorService, "logging", true, "started")
}
