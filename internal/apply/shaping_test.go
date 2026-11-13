// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-APPLY-60. TestShaping_RAPPLY60_HandlerRunsTheScript: a changed shaping script notifies `apply shaping`, which runs `shaping.sh reapply` (the script
// decides by the HA state), after the network handlers and as a "flows" change.
func TestShaping_RAPPLY60_HandlerRunsTheScript(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/usr/lib/dmz/shaping.sh", "#!/bin/sh\n", plan.Mode(0o755), plan.Component("network"), plan.Notify("apply shaping"))
	e, _, run := newEnv(t, p, Extras{}, nil)
	apply(t, e)
	if len(run.Ran("/usr/lib/dmz/shaping.sh reapply")) != 1 {
		t.Errorf("want one shaping.sh reapply, got %v", run.Log)
	}
	if HandlerImpact("apply shaping") != ImpactFlows {
		t.Errorf("impact = %s", HandlerImpact("apply shaping"))
	}
	if _, ok := plan.Handlers["apply shaping"]; !ok {
		t.Error("plan.Handlers does not describe apply shaping")
	}
	seen, order := -1, map[string]int{}
	for i, h := range handlerOrder {
		order[h] = i
		if h == "apply shaping" {
			seen = i
		}
	}
	if seen < 0 || seen < order["reload networkd"] || seen > order["restart kea"] {
		t.Errorf("handler order: apply shaping at %d, reload networkd at %d, restart kea at %d", seen, order["reload networkd"], order["restart kea"])
	}
}

// R-APPLY-60. TestShaping_RAPPLY60_RemovedKeyRemovesTheShaper: with wan.shaping gone from the document the plan has no shaping files and owns no glob for
// them, yet the engine finds the old ones, takes the qdiscs off (`shaping.sh down`) before the script goes, and stops the units.
func TestShaping_RAPPLY60_RemovedKeyRemovesTheShaper(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/kea/kea-dhcp4.conf", "{}", plan.Component("dhcp"))
	e, fsys, run := newEnv(t, p, Extras{}, nil)
	for _, f := range []string{"/usr/lib/dmz/shaping.sh", "/etc/systemd/system/dmz-shaping.service", "/etc/systemd/system/dmz-shaping-sample.service", "/etc/systemd/system/dmz-shaping-sample.timer"} {
		fsys.Put(f, "x", 0o644)
	}
	apply(t, e)
	for _, f := range []string{"/usr/lib/dmz/shaping.sh", "/etc/systemd/system/dmz-shaping.service", "/etc/systemd/system/dmz-shaping-sample.service", "/etc/systemd/system/dmz-shaping-sample.timer"} {
		if _, ok := fsys.Content(f); ok {
			t.Errorf("%s was not removed", f)
		}
	}
	down, gone := run.Index("/usr/lib/dmz/shaping.sh down"), run.Index("daemon-reload")
	if down < 0 || gone < down {
		t.Errorf("shaping.sh down must run before the reload: %d %d in %v", down, gone, run.Log)
	}
	for _, u := range []string{"dmz-shaping.service", "dmz-shaping-sample.timer"} {
		if len(run.Ran("systemctl disable --now "+u)) == 0 {
			t.Errorf("%s was not stopped", u)
		}
	}
}
