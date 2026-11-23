// SPDX-License-Identifier: GPL-2.0-only

package model

import "net/netip"

// Route is a static route (schema v2, docs/dev/design/routing-nat-v2.md S1, R-RT-1): a network behind a router on one LAN zone.
type Route struct {
	To     netip.Prefix `json:"to"`
	Via    netip.Addr   `json:"via"`
	Zone   string       `json:"zone"`   // the LAN zone whose .network carries the route
	Metric int64        `json:"metric"` // 0: none
	Name   string       `json:"name"`   // the label; the to network when the document names none
}

// resolveRoutes reads the `routes` section of a validated v2 document. The zone of a route without `zone` is the one whose network holds via.
func resolveRoutes(cfg dict, lans []*Lan) []Route {
	out := []Route{}
	for _, x := range items(cfg, "routes") {
		r := x.(dict)
		rt := Route{To: must(netip.ParsePrefix(str(get(r, "to")))).Masked(), Via: must(netip.ParseAddr(str(get(r, "via")))), Metric: i64(getd(r, "metric", int64(0)))}
		rt.Name = str(getd(r, "name", rt.To.String()))
		rt.Zone = str(getd(r, "zone", ""))
		for _, l := range lans {
			if rt.Zone == "" && (containsNet(l.Networks(), rt.Via) || l.IPv6 != nil && l.IPv6.Prefix.Contains(rt.Via)) { // R-RT-5: an IPv6 next hop is inside the zone's /64
				rt.Zone = l.Zone
			}
		}
		out = append(out, rt)
	}
	return out
}

func containsNet(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}
