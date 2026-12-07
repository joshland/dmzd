// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
)

// lldp exports the LLDP neighbours (R-LINK-16) on a box that receives LLDP on at least one link: one dmz_lldp_link_enabled{interface} per such link, one
// dmz_lldp_neighbor{interface,chassis,port,system} per neighbour networkd has heard (1 while it is held), and dmz_lldp_up (0 when networkctl failed, so a
// missing neighbour is not mistaken for a gone one). The text of a frame is cleaned and bounded by internal/lldp (R-LINK-11); it is a label, never a decision.
// A neighbour that moved to another port or switch is a new series and the old one ends: `changes()` or `absent()` in Prometheus sees it.
func (s *Source) lldp(ctx context.Context, links []string, add func(string, float64, ...string)) {
	for _, l := range links {
		add("dmz_lldp_link_enabled", 1, "interface", l)
	}
	r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"networkctl", "lldp", "--json=short"}})
	if !r.OK() {
		add("dmz_lldp_up", 0)
		return
	}
	ns, err := lldp.ParseNetworkctl([]byte(r.Stdout))
	if err != nil {
		add("dmz_lldp_up", 0)
		return
	}
	add("dmz_lldp_up", 1)
	for _, n := range ns {
		add("dmz_lldp_neighbor", 1, "interface", n.Iface, "chassis", n.ChassisID, "port", n.PortID, "system", n.SysName)
	}
}
