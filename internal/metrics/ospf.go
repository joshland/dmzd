// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// ospfNeighbor is a row of `birdc show ospf neighbors`: Router ID, Pri, State (Full/BDR, 2-Way/DROther, Init/-, ExStart/-), DTime, Interface, Router IP.
type ospfNeighbor struct {
	routerID, iface, state string
	full                   bool
}

// parseOSPFNeighbors reads the neighbor table; the protocol title lines ("dmz_ospf:") and the header are skipped.
func parseOSPFNeighbors(text string) []ospfNeighbor {
	var out []ospfNeighbor
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || f[0] == "Router" || strings.HasSuffix(f[0], ":") || strings.HasPrefix(f[0], "BIRD") {
			continue
		}
		st := f[2]
		out = append(out, ospfNeighbor{routerID: f[0], iface: f[4], state: st, full: strings.HasPrefix(st, "Full")})
	}
	return out
}

// ospf exports OSPF's neighbors (R-RTG-1, R-RTG-4): each neighbor's adjacency (1 when Full), the counts, and the interfaces the config runs OSPF on, so "configured and nobody
// answers" is a number. Only asked when the config has OSPF (Source.OSPF returns the interface count).
func (s *Source) ospf(ctx context.Context, ifaces int, add func(string, float64, ...string)) {
	add("dmz_ospf_interfaces", float64(ifaces))
	r := s.Run.Run(ctx, apply.Cmd{Argv: []string{"birdc", "show", "ospf", "neighbors"}})
	if !r.OK() {
		add("dmz_ospf_birdc_ok", 0)
		return
	}
	add("dmz_ospf_birdc_ok", 1)
	n, full := 0.0, 0.0
	for _, nb := range parseOSPFNeighbors(r.Stdout) {
		n++
		if nb.full {
			full++
		}
		add("dmz_ospf_neighbor_full", b2f(nb.full), "router_id", nb.routerID, "interface", nb.iface)
	}
	add("dmz_ospf_neighbors", n)
	add("dmz_ospf_neighbors_full", full)
}
