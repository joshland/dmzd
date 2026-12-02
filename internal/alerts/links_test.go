// SPDX-License-Identifier: GPL-2.0-only

package alerts

import "testing"

func TestLinkConds_RHA41_GaveUpAndNoFailoverCanHelp(t *testing.T) {
	cases := []struct {
		name, phase, reason, alarm string
		want                       []string
	}{
		{"healthy", "ready", "sync complete", "", nil},
		{"a takeback yield is not a link failover", "yield", "released to the primary (takeback)", "", nil},
		{"gave the role up for a link", "yield", "link failover: the wan link is down and the peer is fit", "", []string{"AL-HA-19"}},
		{"two links down", "ready", "x", "two or more links are down (wan, lan): no failover can help, the role stays here", []string{"AL-HA-24"}},
		{"both", "yield", "link failover: the lan link is down and the peer is fit", "x", []string{"AL-HA-19", "AL-HA-24"}},
	}
	for _, c := range cases {
		var ids []string
		for _, k := range LinkConds(c.phase, c.reason, c.alarm) {
			ids = append(ids, k.ID)
			if (k.ID == "AL-HA-24") != (k.Severity == "critical") || k.Req != "R-HA-41" {
				t.Errorf("%s: %+v", c.name, k)
			}
		}
		if len(ids) != len(c.want) || (len(ids) > 0 && ids[0] != c.want[0]) {
			t.Errorf("%s: %v, want %v", c.name, ids, c.want)
		}
	}
}
