// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"testing"
)

// TestMultiWANConds_RMWAN8: a down member raises AL-MWAN-1 with its name; every member down adds AL-MWAN-2; new connections on a tier above the lowest
// raise AL-MWAN-3; none down, nothing.
func TestMultiWANConds_RMWAN8(t *testing.T) {
	ids := func(cs []Cond) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.ID+" "+c.Subject)
		}
		return fmt.Sprint(s)
	}
	for _, tc := range []struct {
		name string
		in   []Uplink
		want string
	}{
		{"none configured", nil, "[]"},
		{"all up", []Uplink{{Name: "wan0", Tier: 1, Active: true}, {Name: "wan1", Index: 1, Tier: 2}}, "[]"},
		{"the wan down", []Uplink{{Name: "wan0", Tier: 1, Down: true}, {Name: "wan1", Index: 1, Tier: 2, Active: true}}, "[AL-MWAN-1 wan0 AL-MWAN-3 uplinks]"},
		{"one of a shared tier down", []Uplink{{Name: "wan0", Tier: 1, Down: true}, {Name: "wan1", Index: 1, Tier: 1, Active: true}}, "[AL-MWAN-1 wan0]"},
		{"all down", []Uplink{{Name: "wan0", Tier: 1, Down: true, Active: true}, {Name: "wan1", Index: 1, Tier: 2, Down: true}}, "[AL-MWAN-1 wan0 AL-MWAN-1 wan1 AL-MWAN-2 uplinks]"},
	} {
		if got := ids(MultiWANConds(tc.in)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
