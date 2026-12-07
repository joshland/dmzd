// SPDX-License-Identifier: GPL-2.0-only

package lldp

import (
	"reflect"
	"testing"
)

// TestLLDP_RLINK16_CompareCabling: the two nodes of a pair are compared interface by interface: crossed cables and a neighbour heard on one node only are
// differences; other switches on the same interface, identical readings and an interface without LLDP are not.
func TestLLDP_RLINK16_CompareCabling(t *testing.T) {
	n := func(ifc, chassis string) Neighbour { return Neighbour{Iface: ifc, ChassisID: chassis, PortID: "1"} }
	links := []string{"wan0", "lan0"}
	for _, tc := range []struct {
		name        string
		local, peer []Neighbour
		kinds       []string // kind:iface
	}{
		{"same switches", []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, nil},
		{"each node its own switches", []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, []Neighbour{n("wan0", "cc"), n("lan0", "dd")}, nil},
		{"one switch behind both interfaces", []Neighbour{n("wan0", "aa"), n("lan0", "aa")}, []Neighbour{n("wan0", "aa"), n("lan0", "aa")}, nil},
		{"crossed", []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, []Neighbour{n("wan0", "bb"), n("lan0", "aa")}, []string{"crossed:lan0", "crossed:wan0"}},
		{"the peer hears nothing on the LAN", []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, []Neighbour{n("wan0", "aa")}, []string{"one-sided:lan0"}},
		{"this node hears nothing on the WAN", []Neighbour{n("lan0", "bb")}, []Neighbour{n("wan0", "aa"), n("lan0", "bb")}, []string{"one-sided:wan0"}},
		{"nothing anywhere", nil, nil, nil},
		{"an interface without LLDP is not compared", []Neighbour{n("ens18", "aa")}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, d := range CompareCabling(tc.local, tc.peer, links, "this node", "the peer") {
				got = append(got, d.Kind+":"+d.Iface)
				if d.Text == "" {
					t.Errorf("no text: %+v", d)
				}
			}
			if !reflect.DeepEqual(got, tc.kinds) {
				t.Errorf("%v, want %v", got, tc.kinds)
			}
		})
	}
}
