// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"testing"
	"time"
)

// TestRollbackOnTimeout_RAPPLY53_FirstApplyRemovesTheTable (report-87): a box that had no /etc/nftables.conf has no dmz table after the rollback of its
// first apply; the files are gone and the table that was loaded from them goes too. A box that had the file reloads it and deletes nothing.
func TestRollbackOnTimeout_RAPPLY53_FirstApplyRemovesTheTable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		had        bool // /etc/nftables.conf before (Fedora ships one)
		hadDmz     bool // dmzd's own /etc/dmz/nftables.nft before
		wantDelete bool
	}{
		{"first apply: no nftables.conf before", false, false, true},
		{"Fedora first apply: the distribution's nftables.conf, no dmzd ruleset", true, false, true},
		{"later apply: the old file is loaded back", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fsys, run, clk := newMgr(t)
			if tc.had {
				fsys.Put("/etc/nftables.conf", "old", 0o644)
			}
			if tc.hadDmz {
				fsys.Put("/etc/dmz/nftables.nft", "table inet dmz {}\n", 0o644)
			}
			if _, _, err := m.Apply(context.Background(), Input{Plan: mgrPlan("a")}, "d", nil, 0); err != nil {
				t.Fatal(err)
			}
			run.Log = nil
			clk.Advance(6 * time.Minute)
			got := len(run.Ran("nft delete table inet dmz")) > 0
			if got != tc.wantDelete {
				t.Errorf("table deleted = %v, want %v: %v", got, tc.wantDelete, run.Log)
			}
			if tc.had && len(run.Ran("nft -f /etc/nftables.conf")) == 0 {
				t.Errorf("the old ruleset was not loaded back: %v", run.Log)
			}
		})
	}
}
