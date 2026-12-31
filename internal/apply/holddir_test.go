// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestApply_RAPPLY12_CreatesTheHoldDirectory (report-183): the apply creates /var/lib/dmz/ha (0700) before any component, so keepalived's
// track_file dmz_held (R-HA-59) never points into a missing directory; an existing directory keeps its mode, and a check run creates nothing.
func TestApply_RAPPLY12_CreatesTheHoldDirectory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing uint32 // 0: missing
		check    bool
		want     uint32 // 0: still missing
	}{
		{"missing, apply", 0, false, 0o700},
		{"missing, check", 0, true, 0},
		{"existing keeps its mode", 0o750, false, 0o750},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := NewMemFS()
			if tc.existing != 0 {
				if err := fsys.MkdirMode("/var/lib/dmz/ha", tc.existing); err != nil {
					t.Fatal(err)
				}
			}
			e, _, run := newEnvOn(t, fsys, &plan.Plan{}, Extras{}, func(o *Options) { o.Check = tc.check; o.ManageServices = true })
			run.On(`^nft list table inet dmz`, Result{})
			apply(t, e)
			fi, err := fsys.Lstat("/var/lib/dmz/ha")
			if tc.want == 0 {
				if err == nil {
					t.Fatalf("a check run created /var/lib/dmz/ha")
				}
				return
			}
			if err != nil {
				t.Fatalf("/var/lib/dmz/ha missing after the apply: %v", err)
			}
			if fi.Mode != tc.want {
				t.Errorf("mode = %o, want %o", fi.Mode, tc.want)
			}
		})
	}
}
