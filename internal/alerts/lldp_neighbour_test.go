// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// TestAlerts_RLINK16_NoNeighbour: AL-LINK-2 (problem, info, held 10 minutes) names a link that receives LLDP, has a carrier and has heard no neighbour; it is
// quiet for a link that hears one, a link without a carrier (AL-WAN-1 and the link metrics say that), and while networkctl did not answer.
func TestAlerts_RLINK16_NoNeighbour(t *testing.T) {
	smp := func(name string, v float64, kv ...string) metrics.Sample {
		s := metrics.Sample{Name: name, Value: v}
		for i := 0; i+1 < len(kv); i += 2 {
			s.Labels = append(s.Labels, metrics.Label{K: kv[i], V: kv[i+1]})
		}
		return s
	}
	base := func(up float64, extra ...metrics.Sample) *metrics.Snapshot {
		sn := &metrics.Snapshot{Samples: []metrics.Sample{
			smp("dmz_lldp_up", up),
			smp("dmz_lldp_link_enabled", 1, "interface", "wan0"), smp("dmz_lldp_link_enabled", 1, "interface", "lan0"),
			smp("dmz_link_carrier", 1, "iface", "wan0"), smp("dmz_link_carrier", 1, "iface", "lan0"),
		}}
		sn.Samples = append(sn.Samples, extra...)
		return sn
	}
	for _, tc := range []struct {
		name string
		sn   *metrics.Snapshot
		want []string
	}{
		{"no neighbour anywhere", base(1), []string{"wan0", "lan0"}},
		{"one heard", base(1, smp("dmz_lldp_neighbor", 1, "interface", "wan0", "chassis", "00:aa", "port", "1", "system", "sw")), []string{"lan0"}},
		{"all heard", base(1, smp("dmz_lldp_neighbor", 1, "interface", "wan0"), smp("dmz_lldp_neighbor", 1, "interface", "lan0")), nil},
		{"networkctl failed", base(0), nil},
		{"no carrier", &metrics.Snapshot{Samples: []metrics.Sample{smp("dmz_lldp_up", 1), smp("dmz_lldp_link_enabled", 1, "interface", "wan0"), smp("dmz_link_carrier", 0, "iface", "wan0")}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LLDPNoNeighbour()(tc.sn, nil)
			var subj []string
			for _, c := range got {
				subj = append(subj, c.Subject)
				if c.ID != "AL-LINK-2" || c.Class != Problem || c.Severity != "info" || c.For != LLDPNoNeighbourHold || c.Req != "R-LINK-16" {
					t.Errorf("%+v", c)
				}
			}
			if len(subj) != len(tc.want) {
				t.Fatalf("subjects %v, want %v", subj, tc.want)
			}
			for i := range subj {
				if subj[i] != tc.want[i] {
					t.Errorf("subjects %v, want %v", subj, tc.want)
				}
			}
		})
	}
}
