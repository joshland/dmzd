// SPDX-License-Identifier: GPL-2.0-only

package ctlnet

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestLanZone_RCLI106: the mapping form, a list of one and a named entry of a longer list are the zone a command edits; a longer list without
// --zone, an unknown zone and an absent lan: are refused with the names (the field box's one-zone list was refused before, NEXT-RELEASE 2026-11-25).
func TestLanZone_RCLI106(t *testing.T) {
	const two = "lan:\n  - {name: lan, link: lan0, address: 10.0.0.1/24}\n  - {link: guest0, address: 10.1.0.1/24}\n"
	for _, tc := range []struct{ name, doc, zone, want, err string }{
		{"mapping", "lan: {link: lan0, address: 10.0.0.1/24}\n", "", "10.0.0.1/24", ""},
		{"mapping by its name", "lan: {address: 10.0.0.1/24}\n", "lan0", "10.0.0.1/24", ""},
		{"list of one", "lan:\n  - {name: lan, link: lan0, address: 10.0.0.1/24}\n", "", "10.0.0.1/24", ""},
		{"named entry", two, "guest0", "10.1.0.1/24", ""},
		{"several without --zone", two, "", "", "lan: 2 zones (lan, guest0): name one with --zone"},
		{"unknown zone", two, "dmz", "", `lan: no zone "dmz" (the zones are lan, guest0)`},
		{"absent, no create", "hostname: x\n", "", "", "there is no LAN zone"},
	} {
		d, err := config.Parse([]byte(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		z, err := LanZone(d.(*config.Map), tc.zone, false)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if a, _ := z.Get("address"); a != tc.want {
			t.Errorf("%s: address %v, want %s", tc.name, a, tc.want)
		}
	}
}
