// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-WEB-65: a ruleset reload removes provisioning's runtime opening of webbs, so the engine puts it back (dmzctl provision reinsert) while provisioning
// is on, and only then; a failure is a line, never a failed apply.
func TestReloadNftables_RWEB65_ReinsertsTheProvisioningOpening(t *testing.T) {
	for _, tc := range []struct {
		name      string
		on, fails bool
	}{{"provisioning off", false, false}, {"provisioning on", true, false}, {"reinsert fails: the apply still succeeds", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/dmz/nftables.nft", "table inet dmz {}\n", plan.Mode(0o644), plan.Component("firewall"), plan.Notify("reload nftables"))
			fsys := NewMemFS()
			if tc.on {
				if err := fsys.MkdirAll("/var/lib/dmz"); err != nil {
					t.Fatal(err)
				}
				if err := fsys.WriteFile(ProvisionState, []byte("{}"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			e, _, run := newEnvOn(t, fsys, p, Extras{}, nil)
			if tc.fails {
				run.On(`^dmzctl provision reinsert`, Result{Code: 1, Stderr: "boom"})
			}
			apply(t, e)
			got := len(run.Ran("dmzctl provision reinsert"))
			if want := map[bool]int{false: 0, true: 1}[tc.on]; got != want || len(run.Ran("nft -f /etc/nftables.conf")) != 1 {
				t.Errorf("reinsert ran %d times (want %d):\n%v", got, want, run.Log)
			}
		})
	}
}
