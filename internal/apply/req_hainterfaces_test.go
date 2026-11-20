// SPDX-License-Identifier: GPL-2.0-only

package apply

import "testing"

// R-APPLY-19 (report-26). TestHAInterfaces_RAPPLY19: the interfaces keepalived and conntrackd bind are the WAN (the underlay with a shared WAN), the LAN
// zones and the HA link; a standalone gateway has none.
func TestHAInterfaces_RAPPLY19(t *testing.T) {
	if got := extrasOf(t, "gateway-standalone").HAInterfaces; len(got) != 0 {
		t.Errorf("standalone: %v", got)
	}
	got := extrasOf(t, "gateway-ha-shared-wan").HAInterfaces
	for _, want := range []string{"wan0p", "ha0"} {
		found := false
		for _, g := range got {
			found = found || g == want
		}
		if !found {
			t.Errorf("shared-wan pair: %v lacks %s", got, want)
		}
	}
}
