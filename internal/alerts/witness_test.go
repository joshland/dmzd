// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

func TestWitnessConds_RSW29_WitnessDownIsAWarningAndFailoverIsImpossibleOnTheStandby(t *testing.T) {
	cases := []struct {
		name string
		v    WitnessView
		want []string // ids
	}{
		{"no witness configured", WitnessView{Configured: false}, nil},
		{"witness reachable", WitnessView{Configured: true, Reachable: true}, nil},
		{"the witness refused this node: reachable, no witness alert", WitnessView{Configured: true, Refused: true}, nil},
		{"active node, witness down: AL-WIT-1 only", WitnessView{Configured: true, Active: true}, []string{"AL-WIT-1"}},
		{"standby, witness down: failover impossible too", WitnessView{Configured: true}, []string{"AL-WIT-1", "AL-WIT-2"}},
	}
	for _, c := range cases {
		got := WitnessConds(c.v)
		var ids []string
		for _, g := range got {
			ids = append(ids, g.ID)
			if g.For != WitnessHold || g.Class != Problem || g.Req != "R-SW-29" || g.Reason == "" {
				t.Errorf("%s: %s: %+v", c.name, g.ID, g)
			}
		}
		if strings.Join(ids, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: raised %v, want %v", c.name, ids, c.want)
		}
	}
	if w := WitnessConds(WitnessView{Configured: true}); w[1].Severity != "critical" || !strings.Contains(w[1].Reason, "takeover --force") {
		t.Errorf("AL-WIT-2 must be critical and name the admin override: %+v", w[1])
	}
}
