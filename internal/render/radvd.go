// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// radvd for an HA pair (R-V6-*, R-HA-*): router advertisements from the active node only. Without HA, networkd sends them.

const (
	radvdConf = "/etc/radvd.conf"
	// RadvdService is the unit keepalived's notify script starts on MASTER and stops elsewhere.
	RadvdService = "radvd.service"
)

func init() { Register("radvd", renderRadvd) }

func radvdText(m *model.Model) string {
	out := []string{"# dmzd. radvd runs on the HA master only (keepalived notify script)."}
	for _, l := range m.Lans {
		v6 := l.IPv6
		if v6 == nil || !v6.Ra {
			continue
		}
		out = append(out,
			"interface "+l.Name+" {",
			"    AdvSendAdvert on;",
			"    MinRtrAdvInterval 30;",
			"    MaxRtrAdvInterval 100;          # short: a client that missed the stop message learns of the new master quickly",
			"    AdvManagedFlag off;",
			"    AdvOtherConfigFlag off;",
			"    AdvDefaultLifetime 1800;",
			"    prefix "+v6.Prefix.String()+" {",
			"        AdvOnLink on;",
			"        AdvAutonomous on;",
			"        AdvValidLifetime 86400;",
			"        AdvPreferredLifetime 14400;",
			"    };",
		)
		if len(v6.Dns) > 0 {
			var a []string
			for _, d := range v6.Dns {
				a = append(a, d.String())
			}
			out = append(out, "    RDNSS "+strings.Join(a, " ")+" {", "        AdvRDNSSLifetime 1800;", "    };")
		}
		out = append(out, "};", "")
	}
	return strings.Join(out, "\n") + "\n"
}

// R-V6-11: radvd on the HA master only
func renderRadvd(m *model.Model, p *plan.Plan) {
	p.Own(radvdConf)
	ra := false
	for _, l := range m.Lans {
		if l.IPv6 != nil && l.IPv6.Ra {
			ra = true
		}
	}
	if m.Ha == nil || !ra {
		if m.IPv6On() { // a box that was an HA pair and is not any more: radvd must not start by itself
			p.AddService(RadvdService, "ha", false, "stopped")
		}
		return
	}
	p.AddPackage("radvd")
	p.AddFile(radvdConf, radvdText(m), plan.Component("ha"), plan.Notify())
	p.AddService(RadvdService, "ha", false, "") // started and stopped by the keepalived notify script
}

func itoa(i int) string { return strconv.Itoa(i) }
