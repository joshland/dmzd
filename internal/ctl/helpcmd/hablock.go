// SPDX-License-Identifier: GPL-2.0-only

package helpcmd

import (
	"encoding/json"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// GuardStatus is what the login block reads of the guard's status file (/run/dmz/ha.guard).
type GuardStatus struct {
	VRRP    string           `json:"vrrp"`
	Hold    bool             `json:"hold"`
	Reason  string           `json:"reason"`
	Witness *lease.StatusDoc `json:"witness"`
}

// HABlock is the shared-ha block of the console message (R-CLI-97): this node's role, whether failover is allowed, and the emergency commands. g is nil when the guard's status cannot be read.
func HABlock(g *GuardStatus) string {
	var b strings.Builder
	if g == nil {
		b.WriteString("  HA: status unavailable (dmzctl ha status)\n")
	} else {
		role := "STANDBY"
		switch {
		case g.VRRP == "MASTER":
			role = "ACTIVE (holds the WAN)"
		case g.Hold:
			role = "STANDBY (held)"
		}
		w := "absent"
		fo := "allowed"
		if g.Witness != nil {
			w = g.Witness.State
			if g.Witness.State == lease.ViewFaulted {
				w += " (" + g.Witness.Cause + ")"
			}
			if !g.Witness.Failover.Allowed {
				fo = "blocked (" + g.Witness.Failover.Reason + ")"
			}
		} else if g.Hold && g.VRRP != "MASTER" {
			fo = "blocked (" + g.Reason + ")"
		}
		b.WriteString("  HA: this node is " + role + "; witness: " + w + "\n")
		b.WriteString("  failover: " + fo + "\n")
	}
	b.WriteString("  Take the WAN here:  dmzctl ha takeover --force  (the other node must be down)\n")
	b.WriteString("  Give the WAN up:    dmzctl ha maintenance on    (the peer takes it; off: back)\n")
	return b.String()
}

// haBlock builds the block for this box: only a node of a shared-WAN pair gets one, whatever its witness; a box that cannot be read gets none (a login never fails).
func haBlock(c *cli.Ctx) string {
	doc, err := config.Load(c.RP(paths.Config))
	if err != nil {
		return ""
	}
	m, err := model.Resolve(doc)
	if err != nil || m.Ha == nil || m.Ha.Shared == nil {
		return ""
	}
	var g *GuardStatus
	if raw, err := os.ReadFile(c.RP(paths.HAGuardFile)); err == nil {
		var s GuardStatus
		if json.Unmarshal(raw, &s) == nil {
			g = &s
		}
	}
	return HABlock(g)
}
