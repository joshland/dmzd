// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func roleMemPlan(seed string) *plan.Plan {
	p := &plan.Plan{}
	p.Own("/etc/bird/dmz-role.conf")
	p.AddFile("/etc/bird/dmz-role.conf", seed, plan.Component("bird"), plan.Notify("reload bird"), plan.CreateOnly())
	return p
}

// TestApply_RRTG8_GateOwnsTheRoleFile (Q-RTG-5, option A): a node whose role file says the opposite of the configured role (the gate wrote the VRRP
// state) plans no change for it and runs no `reload bird`, in check mode (the change plan, the converged check) and in a real apply; a missing file
// is created with the configured role as the seed and the handler runs once.
func TestApply_RRTG8_GateOwnsTheRoleFile(t *testing.T) {
	const seed = "define DMZ_STANDBY = false;\n"
	const gate = "define DMZ_STANDBY = true;\n"
	for _, tc := range []struct {
		name     string
		existing string
		check    bool
		want     string
		changes  int
		handlers int
	}{
		{"gate wrote the opposite, apply", gate, false, gate, 0, 0},
		{"gate wrote the opposite, check", gate, true, gate, 0, 0},
		{"missing, apply", "", false, seed, 1, 1},
		{"missing, check", "", true, "", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := NewMemFS()
			if tc.existing != "" {
				fsys.Put("/etc/bird/dmz-role.conf", tc.existing, 0o600) // a different mode is not drift either
			}
			e, _, run := newEnvOn(t, fsys, roleMemPlan(seed), Extras{}, func(o *Options) { o.Check = tc.check; o.ManageServices = true })
			run.On(`^nft list table inet dmz`, Result{}) // the table is loaded: no hold, no ruleset reload (R-APPLY-13)
			r := apply(t, e)
			if got, _ := fsys.Content("/etc/bird/dmz-role.conf"); got != tc.want {
				t.Errorf("file = %q, want %q", got, tc.want)
			}
			if len(r.Files) != tc.changes {
				t.Errorf("file changes = %d, want %d: %+v", len(r.Files), tc.changes, r.Files)
			}
			if len(r.Handlers) != tc.handlers {
				t.Errorf("handlers = %v, want %d", r.Handlers, tc.handlers)
			}
			if tc.handlers == 0 && len(run.Ran("birdc")) != 0 {
				t.Errorf("bird was reloaded: %v", run.Log)
			}
		})
	}
}

// TestApply_RRTG8_RoleFileRemovedWithHA: the apply always owns the removal; a plan that no longer renders the file deletes it.
func TestApply_RRTG8_RoleFileRemovedWithHA(t *testing.T) {
	p := &plan.Plan{}
	p.Own("/etc/bird/dmz-role.conf")
	p.AddFile("/etc/dmz/x.conf", "x", plan.Component("other"))
	fsys := NewMemFS()
	fsys.Put("/etc/bird/dmz-role.conf", "define DMZ_STANDBY = true;\n", 0o644)
	e, _, _ := newEnvOn(t, fsys, p, Extras{}, nil)
	apply(t, e)
	if _, ok := fsys.Content("/etc/bird/dmz-role.conf"); ok {
		t.Error("the role file was not removed")
	}
}
