// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"path/filepath"
	"slices"
	"testing"
)

// TestNICs_SharedHAPairHasTheUnderlayAndTheHALink: the demo's pretend box has every NIC the apply expects renamed (R-APPLY-8 links), so a
// shared-ha node starts: the WAN's underlay wan0p (not wan0, the macvlan), the LAN and the HA link. Reading only wan and lan stopped the apply at
// "not named as configured yet".
func TestNICs_SharedHAPairHasTheUnderlayAndTheHALink(t *testing.T) {
	for _, c := range []struct {
		example string
		want    []nic
	}{
		{"shared-ha", []nic{{"wan0p", "aa:bb:cc:dd:ee:01"}, {"lan0", "aa:bb:cc:dd:ee:02"}, {"ha0", "aa:bb:cc:dd:ee:03"}}},
		{"home", []nic{{"wan0", "aa:bb:cc:dd:ee:01"}, {"home", "aa:bb:cc:dd:ee:02"}, {"iot", "aa:bb:cc:dd:ee:04"}}},
	} {
		doc, _, _, err := loadExample(filepath.Join("..", "..", "examples", c.example))
		if err != nil {
			t.Fatal(err)
		}
		got := nicsOf(doc)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: %v lacks %v", c.example, got, w)
			}
		}
	}
}
