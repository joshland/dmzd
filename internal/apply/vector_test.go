// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"bytes"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-LOG-15: logging.ship.loki removed, so /etc/vector/dmz.toml is stale: the apply removes it and stops and disables vector.service.
func TestVector_RLOG15_KeyRemovedStopsVector(t *testing.T) {
	p := &plan.Plan{}
	p.OwnQuiet("/etc/vector/dmz.toml", "/etc/systemd/system/vector.service.d/dmz.conf")
	p.AddFile("/etc/conntrackd/conntrackd.conf", "x", plan.Component("ha"))
	fsys := NewMemFS()
	fsys.Put("/etc/vector/dmz.toml", "old", 0o644)
	e, _, run := newEnvOn(t, fsys, p, Extras{}, nil)
	run.On(`^systemctl is-enabled vector`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active vector`, Result{Stdout: "active\n"})
	apply(t, e)
	if _, err := fsys.ReadFile("/etc/vector/dmz.toml"); err == nil {
		t.Error("the stale dmz.toml is still there")
	}
	if len(run.Ran("systemctl stop vector.service")) == 0 || len(run.Ran("systemctl disable vector.service")) == 0 {
		t.Errorf("vector was not stopped and disabled: %v", run.Log)
	}
}

// R-LOG-16: a Vector that does not restart is a warning; the apply succeeds.
func TestVector_RLOG16_ARestartFailureIsOnlyAWarning(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/vector/dmz.toml", "data_dir = \"/var/lib/vector\"\n", plan.Component("logging"), plan.Notify("restart vector"))
	p.AddService("vector.service", "logging", true, "started")
	e, _, run := newEnv(t, p, Extras{}, nil)
	var out bytes.Buffer
	e.Out = &out
	run.On(`^systemctl restart vector.service`, Result{Code: 1, Stderr: "Job for vector.service failed"})
	apply(t, e)
	if len(run.Ran("systemctl restart vector.service")) == 0 {
		t.Fatalf("vector was not restarted: %v", run.Log)
	}
	if !strings.Contains(out.String(), "warning: vector.service did not start") {
		t.Errorf("no warning:\n%s", out.String())
	}
}

// R-LOG-16, report-133 (rig-1 run 1627): a Vector already in its start limit is started by the services step, not by the handler; that failure is a
// warning too, never the apply's failure.
func TestVector_RLOG16_AStartFailureInTheServicesStepIsOnlyAWarning(t *testing.T) {
	p := &plan.Plan{}
	p.AddService("vector.service", "logging", true, "started")
	e, _, run := newEnv(t, p, Extras{}, nil)
	var out bytes.Buffer
	e.Out = &out
	run.On(`^systemctl is-enabled vector.service`, Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active vector.service`, Result{Code: 3, Stdout: "failed\n"})
	run.On(`^systemctl start vector.service`, Result{Code: 1, Stderr: "Job for vector.service failed because start of the service was attempted too often."})
	apply(t, e)
	if len(run.Ran("systemctl start vector.service")) == 0 {
		t.Fatalf("vector was not started: %v", run.Log)
	}
	if !strings.Contains(out.String(), "warning: vector.service did not start") {
		t.Errorf("no warning:\n%s", out.String())
	}
}
