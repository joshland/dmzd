// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// TestAlerts_RLINK14_WanAdvertise: AL-LINK-1 fires (problem, warning, subject the WAN) while the WAN sends LLDP and is gone when it does not (Q-LINK-2 amendment).
func TestAlerts_RLINK14_WanAdvertise(t *testing.T) {
	got := LLDPWanConds("wan0", true)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	c := got[0]
	if c.ID != "AL-LINK-1" || c.Class != Problem || c.Severity != "warning" || c.Subject != "wan0" || c.Req != "R-LINK-14" {
		t.Errorf("%+v", c)
	}
	if !strings.Contains(c.Reason, "names itself") || !strings.Contains(c.Reason, "wan.lldp.advertise") {
		t.Errorf("reason must say what it does and how to turn it off: %s", c.Reason)
	}
	if LLDPWanConds("wan0", false) != nil {
		t.Error("not advertising, but an alert")
	}
}
