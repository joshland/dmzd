// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

const dhcpcdOld = "allowinterfaces wan0\nwhitelist 10.77.9.1\n"
const dhcpcdNew = "allowinterfaces wan0\nwhitelist 100.64.77.1\n"

func dhcpcdPlan(content string) *plan.Plan {
	p := &plan.Plan{}
	p.AddFile(paths.DhcpcdConf, content, plan.Component("ha"), plan.Notify("restart dhcpcd-wan"))
	return p
}

// R-SW-46, Q-HA-35: a changed dhcpcd-wan.conf (the pinned wan.dhcp_servers) restarts dhcpcd at once on the node that holds the shared WAN, stopped
// without a release and started again with the file; the standby, which has no shared WAN device, runs nothing and reads the file at its next pivot.
func TestDhcpcdWan_RSW46_RestartOnlyWhereTheSharedWanIs(t *testing.T) {
	for _, tc := range []struct {
		name string
		held bool
	}{{"active node", true}, {"standby", false}} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := NewMemFS()
			fsys.Put(paths.DhcpcdConf, dhcpcdOld, 0o644)
			if tc.held {
				fsys.Put("/sys/class/net/wan0", "", 0o644)
			}
			e, _, run := newEnvOn(t, fsys, dhcpcdPlan(dhcpcdNew), Extras{SharedWan: "wan0"}, nil)
			apply(t, e)
			stop, start := run.Index("dhcpcd -f /etc/dmz/dhcpcd-wan.conf -x wan0"), run.Index("dhcpcd -f /etc/dmz/dhcpcd-wan.conf -b wan0")
			if tc.held && (stop < 0 || start < 0 || stop > start) {
				t.Errorf("the active node must stop and then start dhcpcd: stop %d start %d\n%s", stop, start, strings.Join(run.Log, "\n"))
			}
			if !tc.held && (stop >= 0 || start >= 0) {
				t.Errorf("the standby must not touch dhcpcd:\n%s", strings.Join(run.Log, "\n"))
			}
		})
	}
}

// R-SW-46: a rollback runs the restored file's handler with no input; the handler finds the device in the file itself, so the old list acts again at once.
func TestDhcpcdWan_RSW46_RollbackRestartsWithoutAnInput(t *testing.T) {
	fsys := NewMemFS()
	fsys.Put(paths.DhcpcdConf, dhcpcdOld, 0o644)
	fsys.Put("/sys/class/net/wan0", "", 0o644)
	e, _, run := newEnvOn(t, fsys, &plan.Plan{}, Extras{}, nil)
	e.notified = map[string]bool{"restart dhcpcd-wan": true}
	if err := e.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if run.Index("-b wan0") < 0 {
		t.Errorf("no restart from the file alone:\n%s", strings.Join(run.Log, "\n"))
	}
}

// R-SW-46, Q-HA-35: the plan warns, before anything changes, that the WAN is interrupted when the pinned servers change on the node that holds the
// shared WAN; whether it holds it is an observed fact the hash covers (a pivot between plan and apply makes the plan stale). The standby gets a
// plain note, and a plan that does not touch the file says nothing. The handler is a flows-class action (R-APPLY-57).
func TestDhcpcdWan_RSW46_PlanWarnsBeforeTheApply(t *testing.T) {
	m, fsys, _, _ := newMgr(t)
	fsys.Put(paths.DhcpcdConf, dhcpcdOld, 0o644)
	in := Input{Plan: dhcpcdPlan(dhcpcdNew), Extras: Extras{SharedWan: "wan0"}}

	standby := m.Plan(context.Background(), in, "doc")
	if standby.WanInterruption() != "" || standby.Facts["shared_wan_held"] != "no" {
		t.Errorf("standby: %q %v", standby.WanInterruption(), standby.Facts)
	}
	if !strings.Contains(strings.Join(standby.Effects, "\n"), "reads them at its next pivot") {
		t.Errorf("standby effects: %v", standby.Effects)
	}

	fsys.Put("/sys/class/net/wan0", "", 0o644)
	active := m.Plan(context.Background(), in, "doc")
	w := active.WanInterruption()
	for _, want := range []string{"WARNING", "wan.dhcp_servers", "interrupted", "NO INTERNET"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning lacks %q:\n%s", want, w)
		}
	}
	if !strings.Contains(strings.Join(active.Effects, "\n"), "WARNING") || active.Impact != ImpactFlows {
		t.Errorf("active: effects %v impact %s", active.Effects, active.Impact)
	}
	if active.Hash == standby.Hash {
		t.Error("the plan's hash does not cover whether the node holds the shared WAN")
	}

	same := m.Plan(context.Background(), Input{Plan: dhcpcdPlan(dhcpcdOld), Extras: Extras{SharedWan: "wan0"}}, "doc")
	if same.WanInterruption() != "" || len(same.Handlers) != 0 {
		t.Errorf("an unchanged file: %q %v", same.WanInterruption(), same.Handlers)
	}
}
