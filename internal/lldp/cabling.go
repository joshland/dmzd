// SPDX-License-Identifier: GPL-2.0-only

package lldp

import (
	"fmt"
	"sort"
	"strings"
)

// Cabling difference kinds (R-LINK-16).
const (
	CableCrossed  = "crossed"   // a switch heard on one interface of this node is heard on another interface of the peer, and not on the same one
	CableOneSided = "one-sided" // one node hears a neighbour on an interface and the other hears none there
)

// CableDiff is one difference between the neighbours the two nodes of a pair hear.
type CableDiff struct {
	Kind  string
	Iface string // the interface the difference is about (the name both nodes use)
	Text  string
}

// CompareCabling compares what the two nodes of a pair hear (R-LINK-16). Both nodes name their interfaces alike (the pair shares one configuration), so the
// readings are compared interface by interface, by the neighbour's chassis id. Different switches on the same interface are not a difference (each node may
// have its own); two kinds are: a chassis heard on interface A of one node and on a different interface B of the other, and not on A there (the cables are
// crossed, a WAN and a LAN plugged the wrong way round on one node), and a neighbour on an interface of one node where the other hears none.
// local and peer are the readings of the two nodes; only the interfaces in `links` (those with LLDP enabled) are compared; localName and peerName label the
// text ("this node", "the peer"). The result is sorted by interface.
func CompareCabling(local, peer []Neighbour, links []string, localName, peerName string) []CableDiff {
	on := map[string]bool{}
	for _, l := range links {
		on[l] = true
	}
	index := func(ns []Neighbour) map[string]map[string]bool { // interface -> chassis set
		m := map[string]map[string]bool{}
		for _, n := range ns {
			if !on[n.Iface] || n.ChassisID == "" {
				continue
			}
			if m[n.Iface] == nil {
				m[n.Iface] = map[string]bool{}
			}
			m[n.Iface][n.ChassisID] = true
		}
		return m
	}
	l, p := index(local), index(peer)
	var out []CableDiff
	crossed := map[string]bool{}
	cross := func(a map[string]map[string]bool, b map[string]map[string]bool, aName, bName string) {
		for _, ifc := range sortedKeys(a) {
			for _, ch := range sortedKeys(a[ifc]) {
				if b[ifc][ch] {
					continue
				}
				var elsewhere []string
				for _, other := range sortedKeys(b) {
					if other != ifc && b[other][ch] {
						elsewhere = append(elsewhere, other)
					}
				}
				sort.Strings(elsewhere)
				if len(elsewhere) > 0 {
					key := ifc
					if !crossed[key] {
						crossed[key] = true
						out = append(out, CableDiff{Kind: CableCrossed, Iface: ifc, Text: fmt.Sprintf("%s hears %s on %s, but %s hears it on %s: the cables may be crossed",
							aName, ch, ifc, bName, strings.Join(elsewhere, ", "))})
					}
				}
			}
		}
	}
	cross(l, p, localName, peerName)
	cross(p, l, peerName, localName)
	seen := map[string]bool{}
	for _, d := range out {
		seen[d.Iface] = true
	}
	for _, ifc := range links {
		if seen[ifc] {
			continue
		}
		switch {
		case len(l[ifc]) > 0 && len(p[ifc]) == 0:
			out = append(out, CableDiff{Kind: CableOneSided, Iface: ifc, Text: fmt.Sprintf("%s hears a neighbour on %s and %s hears none", localName, ifc, peerName)})
		case len(p[ifc]) > 0 && len(l[ifc]) == 0:
			out = append(out, CableDiff{Kind: CableOneSided, Iface: ifc, Text: fmt.Sprintf("%s hears a neighbour on %s and %s hears none", peerName, ifc, localName)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Iface < out[j].Iface })
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
