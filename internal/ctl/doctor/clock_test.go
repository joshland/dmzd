// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"
)

func clockFinding(t *testing.T, fs []Finding, check string) Finding {
	t.Helper()
	for _, x := range fs {
		if x.Check == check {
			return x
		}
	}
	t.Fatalf("no %s finding in %+v", check, fs)
	return Finding{}
}

// TestDiagnose_RHA34_PeerClock: the doctor's own reading of the peer's clock (a VIP pair has no guard) errors at the threshold and not below it, in either
// direction, and a peer that cannot be read is a warning.
func TestDiagnose_RHA34_PeerClock(t *testing.T) {
	f := newFixture(t, tunnels)
	tests := []struct {
		name  string
		off   float64
		err   error
		level Level
		alert string
		text  string
	}{
		{"in step", 0.012, nil, OK, "", "within 0.012 s"},
		{"just under", 1.99, nil, OK, "", "within 1.990 s"},
		{"at the threshold", 2.0, nil, Defect, "AL-HA-31", "2.0 s ahead of"},
		{"peer behind", -6.4, nil, Defect, "AL-HA-31", "6.4 s behind"},
		{"beyond the replay window", 25, nil, Defect, "AL-HA-31", "refused beyond 10 s"},
		{"peer cannot be read", 0, errors.New("connection refused"), Warn, "", "cannot read the peer's clock"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerClock: func() (float64, float64, error) { return tc.off, 0.003, tc.err }})
			g := clockFinding(t, fs, "ha.clock.peer")
			if g.Level != tc.level || g.Alert != tc.alert || !strings.Contains(g.Text, tc.text) {
				t.Fatalf("%+v, want level %v alert %q text containing %q", g, tc.level, tc.alert, tc.text)
			}
		})
	}
	// without the reader nothing is said
	for _, x := range Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame()}) {
		if strings.HasPrefix(x.Check, "ha.clock") {
			t.Fatalf("a finding without a peer reader: %+v", x)
		}
	}
}

// TestDiagnose_RHA34_GuardAlarm: the guard's AL-HA-31 in its status file is a defect finding of its own, with the source it came from.
func TestDiagnose_RHA34_GuardAlarm(t *testing.T) {
	f := newFixture(t, tunnels)
	f.write(t, "/run/dmz/ha.guard", `{"phase":"ready","ready":true,"clock":{"offset":4.9,"alarms":[{"id":"AL-HA-31","subject":"ll:ha0"}]}}`, 0o644)
	g := clockFinding(t, Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame()}), "ha.clock")
	if g.Level != Defect || g.Alert != "AL-HA-31" || !strings.Contains(g.Text, "ll:ha0") || !strings.Contains(g.Text, "chronyc tracking") {
		t.Fatalf("%+v", g)
	}
}
