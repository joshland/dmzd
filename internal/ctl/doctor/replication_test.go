// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ctstat"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestDiagnose_RHA36_Replication: the doctor compares the standby's external cache with the active node's internal cache from either node; a standby
// that holds under half of 100 or more flows is a warning with the fix (report-81), a healthy pair is OK with the counts, a peer that cannot be read is a
// warning, and a node without a link to its peer's API or outside MASTER and BACKUP says nothing.
func TestDiagnose_RHA36_Replication(t *testing.T) {
	f := newFixture(t, tunnels)
	tests := []struct {
		name  string
		state string
		local ctstat.Stats
		peer  *api.ConntrackCounts
		err   error
		level Level
		text  string
	}{
		{"standby short", "BACKUP", ctstat.Stats{Internal: 3, External: 146}, &api.ConntrackCounts{Internal: 700}, nil, Warn, "the standby holds 146 of the active node's 700 flows (under 50%)"},
		{"active sees a short standby", "MASTER", ctstat.Stats{Internal: 700}, &api.ConntrackCounts{External: 146}, nil, Warn, "sudo dmzctl ha resync"},
		{"healthy", "MASTER", ctstat.Stats{Internal: 700}, &api.ConntrackCounts{External: 690}, nil, OK, "the standby holds 690 of the active node's 700 flows"},
		{"peer unreadable", "BACKUP", ctstat.Stats{}, nil, errors.New("connection refused"), Warn, "cannot compare the conntrackd caches with the peer: connection refused"},
		{"no peer link", "BACKUP", ctstat.Stats{}, nil, errNoPeerLink, "", ""},
		{"fault", "FAULT", ctstat.Stats{Internal: 700}, &api.ConntrackCounts{External: 1}, nil, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f.write(t, "/run/dmz/ha.state", tc.state+"\n", 0o644)
			fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(),
				Replication: func(*model.Model) (ctstat.Stats, *api.ConntrackCounts, error) { return tc.local, tc.peer, tc.err }})
			var got *Finding
			for i := range fs {
				if fs[i].Check == "ha.replication" {
					got = &fs[i]
				}
			}
			if tc.level == "" {
				if got != nil {
					t.Fatalf("unexpected finding %+v", *got)
				}
				return
			}
			if got == nil || got.Level != tc.level || !strings.Contains(got.Text, tc.text) {
				t.Fatalf("%+v, want level %v text containing %q", got, tc.level, tc.text)
			}
		})
	}
}
