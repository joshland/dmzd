// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// R-NET-13: AL-NET-8 names each NIC outside dmzd's control with its addresses, in name order; it is a problem (it clears with the condition) with a hold.
func TestNICOutside_RNET13_OneAlertPerNIC(t *testing.T) {
	got := NICOutsideConds(map[string][]string{"ens22": {"192.0.2.50"}, "ens21": {"198.51.100.7", "2001:db8::7"}})
	if len(got) != 2 || got[0].Subject != "ens21" || got[1].Subject != "ens22" {
		t.Fatalf("%+v", got)
	}
	for _, c := range got {
		if c.ID != "AL-NET-8" || c.Class != Problem || c.Severity != "warning" || c.For != NICOutsideHold || c.Req != "R-NET-13" {
			t.Errorf("%+v", c)
		}
	}
	if !strings.Contains(got[0].Reason, "198.51.100.7, 2001:db8::7") {
		t.Errorf("reason: %s", got[0].Reason)
	}
	if NICOutsideConds(nil) != nil {
		t.Error("no NIC outside, but an alert")
	}
}
