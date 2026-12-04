// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

func natLeakSample(n float64) metrics.Sample {
	return metrics.Sample{Name: "dmz_nft_counter_packets_total", Labels: []metrics.Label{{K: "name", V: "nat_leak"}}, Value: n}
}

// R-NAT-8. TestNATLeak_RNAT8_RaisesWhenTheCounterRises: AL-NAT-1 is a critical defect raised at once when the nat_leak counter rose between two looks,
// naming the count, the self-heal and the manual fix; a steady counter (or the ha_leak counter) raises nothing; it stays until acknowledged; it is one of the
// standard rules.
func TestNATLeak_RNAT8_RaisesWhenTheCounterRises(t *testing.T) {
	t0 := time.Unix(1000, 0)
	if c := NATLeak(snap(t0, 10, natLeakSample(5)), snap(t0, 0, natLeakSample(5))); len(c) != 0 {
		t.Errorf("steady: %+v", c)
	}
	if c := NATLeak(snap(t0, 10, leak(5)), snap(t0, 0, leak(0))); len(c) != 0 {
		t.Errorf("ha_leak is not nat_leak: %+v", c)
	}
	c := NATLeak(snap(t0, 10, natLeakSample(7)), snap(t0, 0, natLeakSample(4)))
	if len(c) != 1 || c[0].ID != "AL-NAT-1" || c[0].Severity != "critical" || c[0].Class != Defect || c[0].For != 0 || c[0].Req != "R-NAT-8" {
		t.Fatalf("%+v", c)
	}
	for _, w := range []string{"3 packets with a LAN source", "R-NAT-9", "journalctl -t dmz-nat", "dmzctl conn nat-heal", "conntrack -D -s <host> -q <host>"} {
		if !strings.Contains(c[0].Reason, w) {
			t.Errorf("reason lacks %q: %s", w, c[0].Reason)
		}
	}
	e := &Engine{Rules: Standard("wan0")}
	e.Eval(snap(t0, 0, natLeakSample(0)))
	e.Eval(snap(t0, 10, natLeakSample(1)))
	e.Eval(snap(t0, 600, natLeakSample(1)))
	if state(e, "AL-NAT-1") != "firing" {
		t.Errorf("AL-NAT-1 is standard and stays until acknowledged: %v", e.List(true))
	}
}

// R-NAT-8 (report-96). TestNATLeak_RNAT8_TakeoverRiseIsAWarning: a rise while the role-change limiter counts a change is the known conntrackd effect at a takeover:
// a warning of class problem, not the critical defect; with no role change it stays the defect.
func TestNATLeak_RNAT8_TakeoverRiseIsAWarning(t *testing.T) {
	t0 := time.Unix(1000, 0)
	rate := func(n float64) metrics.Sample { return metrics.Sample{Name: "dmz_ha_rolerate_changes", Value: n} }
	for _, tc := range []struct {
		name  string
		extra []metrics.Sample
		sev   string
		class Class
	}{
		{"no limiter metric", nil, "critical", Defect},
		{"no role change", []metrics.Sample{rate(0)}, "critical", Defect},
		{"after a role change", []metrics.Sample{rate(1)}, "warning", Problem},
	} {
		c := NATLeak(snap(t0, 10, append([]metrics.Sample{natLeakSample(7)}, tc.extra...)...), snap(t0, 0, natLeakSample(4)))
		if len(c) != 1 || c[0].ID != "AL-NAT-1" || c[0].Severity != tc.sev || c[0].Class != tc.class {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
}
