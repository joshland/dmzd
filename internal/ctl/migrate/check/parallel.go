// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
)

// beside and addrsOf are the parallel package's: the posture comes from the addresses (Q-MIG-5 decision 1, R-MIG-15).
var (
	beside  = parallel.Beside
	addrsOf = parallel.Addrs
)

// conflicts are the parallel conflicts of gateway.yml beside the box in service (Q-MIG-5 decisions 2 to 4): an address that the box in
// service also holds, DHCP on in a zone the box serves, the HE tunnel on; and a BGP neighbour, which must accept this node's address first.
func conflicts(exp, dep any) []Row {
	var out []Row
	old, held := addrsOf(exp), addrsOf(dep)
	addrs := make([]string, 0, len(old))
	for a := range old {
		if held[a] != "" {
			addrs = append(addrs, a)
		}
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		out = append(out, Row{V: Conflict, Area: areaOf(held[a]), Key: a, Sense: old[a], YML: held[a],
			Why: "duplicate: the box in service holds this address too; keep it only on purpose (two hosts answer for it), or give this node its own"})
	}
	ez, dz := zonesOf(exp), zonesOf(dep)
	for _, n := range sortedKeys(dz) {
		y := dz[n]
		e, ok := ez[n]
		if !ok || !y.DHCPOn || !e.DHCPOn || (y.Range == "" && len(y.Res) == 0) {
			continue
		}
		out = append(out, Row{V: Conflict, Area: "dhcp", Key: fmt.Sprintf("%s %s", y.Name, n), Sense: "DHCP on", YML: "dhcp.enabled: true",
			Why: "two DHCP servers on one LAN: set dhcp.enabled: false in this zone until the cutover (the range and reservations stay)"})
	}
	if get(exp, "wan", "ipv6", "tunnel") != nil && get(dep, "wan", "ipv6", "tunnel") != nil && on(get(dep, "wan", "ipv6", "tunnel", "enabled"), true) {
		out = append(out, Row{V: Conflict, Area: "wan", Key: "ipv6.tunnel", Sense: "HE tunnel " + str(get(exp, "wan", "ipv6", "tunnel", "server_ipv4")), YML: "enabled",
			Why: "the tunnel update moves the HE tunnel to this node's WAN address and takes IPv6 from the box in service: set wan.ipv6.tunnel.enabled: false until the cutover"})
	}
	en := map[string]bool{}
	for _, nb := range list(exp, "routing", "bgp", "neighbors") {
		en[str(get(nb, "address"))] = true
	}
	if on(get(dep, "routing", "bgp", "enabled"), false) {
		for _, nb := range list(dep, "routing", "bgp", "neighbors") {
			if a := str(get(nb, "address")); en[a] {
				out = append(out, Row{V: Review, Area: "bgp", Key: "neighbor " + a, Sense: "a peer of the box in service", YML: "AS " + str(get(nb, "asn")),
					Why: "the peer must also accept this node's address before the session comes up"})
			}
		}
	}
	return out
}

// areaOf is the report area of a place in gateway.yml ("zone lan0", "wan.address", "ha.vip.lan").
func areaOf(where string) string {
	switch {
	case strings.HasPrefix(where, "ha."):
		return "ha"
	case strings.HasPrefix(where, "wan"):
		return "wan"
	}
	return "zone"
}
