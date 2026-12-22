// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// Q-RTG-9 (R-RTG-15, R-NAT-7): a zone's remote_networks may be an envelope over the box's own networks. Its client networks are the envelope
// with every network the box has elsewhere carved out (the other zone, its route, the WAN): the lan0 set holds disjoint prefixes, covers a
// site inside the envelope and none of the other zone's networks; the ruleset loads; the BGP import keeps the wide envelope behind the guards.
func TestRemoteEnvelope_QRTG9_CarvedClientNetsAndTheWideImport(t *testing.T) {
	m, p := renderShapingCase(t, "remote-envelope")
	var lan0 = m.Lans[0]
	nets := m.ClientNets(lan0)
	for i, a := range nets {
		for _, b := range nets[i+1:] {
			if a.Overlaps(b) {
				t.Errorf("the client networks of lan0 overlap: %s and %s", a, b)
			}
		}
	}
	covered := func(s string) bool {
		a := netip.MustParsePrefix(s)
		for _, n := range nets {
			if n.Bits() <= a.Bits() && n.Contains(a.Addr()) {
				return true
			}
		}
		return false
	}
	for _, in := range []string{"10.10.0.0/24", "10.40.0.0/16", "10.60.1.0/24", "172.16.5.0/24", "192.168.1.0/24"} {
		if !covered(in) {
			t.Errorf("lan0's clients lack %s: %v", in, nets)
		}
	}
	for _, out := range []string{"10.30.0.0/24", "10.88.0.0/16"} { // the other zone and its route
		for _, n := range nets {
			if n.Overlaps(netip.MustParsePrefix(out)) {
				t.Errorf("lan0's clients include %s (%s), which is behind the other zone", n, out)
			}
		}
	}
	all := m.AllClientNets()
	for i, a := range all {
		for _, b := range all[i+1:] {
			if a.Overlaps(b) {
				t.Errorf("lan_nets overlap: %s and %s", a, b)
			}
		}
	}
	nft, ok := fileText(p, "/etc/dmz/nftables.nft")
	if !ok {
		t.Fatal("no ruleset")
	}
	nftCheck(t, []byte(nft))
	bird, ok := fileText(p, "/etc/bird/dmz-routing.conf")
	if !ok {
		t.Fatal("no dmz-routing.conf")
	}
	imp := regexp.MustCompile(`(?s)protocol bgp dmzbgp_edge \{.*?import filter \{(.*?)\};`).FindStringSubmatch(bird)
	if imp == nil {
		t.Fatalf("no import filter for edge:\n%s", bird)
	}
	own := strings.Index(imp[1], "DMZ_RTG_OWN")
	acc := strings.Index(imp[1], "10.0.0.0/8+")
	if own < 0 || acc < 0 || own > acc {
		t.Errorf("the import must refuse the box's own networks before it accepts the envelope 10.0.0.0/8:\n%s", imp[1])
	}
}
