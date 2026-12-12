// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"net/netip"
	"testing"
)

// Q-RTG-8: accept is a loss limiter under the zone's bound: an entry inside it stays, a wider one becomes the bound networks inside it, one with no overlap comes to
// nothing; each entry not inside the bound is listed with what it came to, and the result keeps the order without duplicates.
func TestNarrowToBound_QRTG8_TheZoneIsTheCeiling(t *testing.T) {
	P := func(s ...string) (out []netip.Prefix) {
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	bound := P("10.12.1.0/24", "10.50.1.0/24")
	got, notes := NarrowToBound(P("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "10.12.1.128/25", "10.12.0.0/16"), bound)
	if want := P("10.12.1.0/24", "10.50.1.0/24", "10.12.1.128/25"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("accept %v, want %v", got, want)
	}
	want := []string{"192.168.0.0/16 -> nothing on this zone", "10.0.0.0/8 -> 10.12.1.0/24, 10.50.1.0/24", "172.16.0.0/12 -> nothing on this zone", "10.12.0.0/16 -> 10.12.1.0/24"}
	if fmt.Sprint(notes) != fmt.Sprint(want) {
		t.Errorf("notes %q, want %q", notes, want)
	}
	if got, notes := NarrowToBound(P("10.12.1.0/24"), bound); len(got) != 1 || len(notes) != 0 {
		t.Errorf("an entry inside the bound is kept with no note: %v %v", got, notes)
	}
}
