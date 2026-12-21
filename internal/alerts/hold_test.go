// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// R-HA-59: a held node is in FAULT on purpose: AL-HA-35 (information) in place of AL-HA-20 (critical); without the hold FAULT stays AL-HA-20.
func TestAlerts_RHA59_HeldIsInformationNotFault(t *testing.T) {
	fault := metrics.Sample{Name: "dmz_ha_state", Labels: []metrics.Label{{K: "state", V: "FAULT"}}, Value: 1}
	for _, tc := range []struct {
		name    string
		samples []metrics.Sample
		id, sev string
	}{
		{"fault", []metrics.Sample{fault}, "AL-HA-20", "critical"},
		{"held", []metrics.Sample{fault, {Name: "dmz_ha_held", Value: 1}}, "AL-HA-35", "info"},
		{"released", []metrics.Sample{fault, {Name: "dmz_ha_held", Value: 0}}, "AL-HA-20", "critical"},
	} {
		got := HAFault(&metrics.Snapshot{Samples: tc.samples}, nil)
		if len(got) != 1 || got[0].ID != tc.id || got[0].Severity != tc.sev {
			t.Errorf("%s: %+v, want one %s %s", tc.name, got, tc.id, tc.sev)
		}
	}
}
