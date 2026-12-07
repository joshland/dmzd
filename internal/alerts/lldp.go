// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// LLDPNoNeighbourHold is how long a link with a carrier may hear no LLDP neighbour before AL-LINK-2 is raised: a neighbour announces every 30 s and a switch
// that was just plugged in or reloaded needs a moment; ten minutes is a lost neighbour.
const LLDPNoNeighbourHold = 10 * time.Minute

// LLDPNoNeighbour is AL-LINK-2 (R-LINK-16): a link on which networkd receives LLDP (`dmz_lldp_link_enabled`) has a carrier (`dmz_link_carrier`) and has heard
// no neighbour (`dmz_lldp_neighbor`) while networkctl answered (`dmz_lldp_up` is 1; a failed networkctl raises nothing). It is information, not a fault: a
// device that sends no LLDP (an unmanaged switch, a host) leaves the link without a neighbour for good, and the alert then says only that, so the switch that
// should be there can be told from the one that is not. It also covers the loss of a neighbour that was there (the cable moved to a port without LLDP).
func LLDPNoNeighbour() Rule {
	return func(cur, _ *metrics.Snapshot) []Cond {
		up := false
		enabled := map[string]bool{}
		carrier := map[string]bool{}
		heard := map[string]bool{}
		for _, s := range cur.Samples {
			switch s.Name {
			case "dmz_lldp_up":
				up = s.Value == 1
			case "dmz_lldp_link_enabled":
				enabled[label(s, "interface")] = s.Value == 1
			case "dmz_link_carrier":
				carrier[label(s, "iface")] = s.Value == 1
			case "dmz_lldp_neighbor":
				if s.Value == 1 {
					heard[label(s, "interface")] = true
				}
			}
		}
		if !up {
			return nil
		}
		var out []Cond
		for _, s := range cur.Samples { // the order of the samples is the order of the links
			if s.Name != "dmz_lldp_link_enabled" {
				continue
			}
			ifc := label(s, "interface")
			if !enabled[ifc] || !carrier[ifc] || heard[ifc] {
				continue
			}
			out = append(out, Cond{ID: "AL-LINK-2", Subject: ifc, Class: Problem, Severity: "info", For: LLDPNoNeighbourHold, Req: "R-LINK-16",
				Reason: "LLDP is on for " + ifc + " and the link is up, but no neighbour has announced itself: the device at the other end sends no LLDP (an unmanaged switch, a host), " +
					"LLDP is filtered on its port, or the cable moved to such a port; `dmzctl status lldp` shows what is heard on the other links"})
		}
		return out
	}
}
