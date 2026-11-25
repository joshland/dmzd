// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Q-MIG-5 decision 1: no mode switch, the addresses decide. A node is beside the box in service when a zone it shares with the export (the
// same network) holds none of the export's addresses in that network, neither as its zone address nor carried (ha.vip, a secondary address).
// Otherwise it replaces the box (a cutover).

// beside returns whether gateway.yml runs beside the box in service, and the zones that say so ("lan0 10.20.0.0/24 has 10.20.0.5, the export 10.20.0.1").
func beside(exp, dep any) (bool, []string) {
	old, held := addrsOf(exp), addrsOf(dep)
	ez, dz := zonesOf(exp), zonesOf(dep)
	var own []string
	for _, n := range sortedKeys(dz) {
		e, ok := ez[n]
		if !ok {
			continue
		}
		pfx, _ := netip.ParsePrefix(n)
		holds := false
		for a := range old {
			if ip, err := netip.ParseAddr(a); err == nil && pfx.Contains(ip) && held[a] != "" {
				holds = true
			}
		}
		if !holds {
			own = append(own, fmt.Sprintf("%s %s has %s, the export %s", dz[n].name, n, host(dz[n].addr), host(e.addr)))
		}
	}
	return len(own) > 0, own
}

// addrsOf is every address a file puts on its box, each with where it is: the zone addresses, a static WAN address and the HA virtual and
// secondary addresses (carried). For the converted export that is the box in service.
func addrsOf(doc any) map[string]string {
	out := map[string]string{}
	for _, z := range zonesOf(doc) {
		out[host(z.addr)] = "zone " + z.name
	}
	if a := host(str(get(doc, "wan", "address"))); isAddr(a) { // not "dhcp"
		out[a] = "wan.address"
	}
	for a, w := range carried(doc) {
		out[a] = w
	}
	return out
}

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
		if !ok || !y.dhcpOn || !e.dhcpOn || (y.rng == "" && len(y.res) == 0) {
			continue
		}
		out = append(out, Row{V: Conflict, Area: "dhcp", Key: fmt.Sprintf("%s %s", y.name, n), Sense: "DHCP on", YML: "dhcp.enabled: true",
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

func isAddr(s string) bool { _, err := netip.ParseAddr(s); return err == nil }
