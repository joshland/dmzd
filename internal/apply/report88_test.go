// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestBootRecovery_RAPPLY53_MissingFileIsNotFatal (report-88): the rollback removes /etc/sysctl.d/90-dmz.conf and must not then reload sysctl from it;
// and a handler that fails during the boot rollback is reported but does not stop the daemon (the state is cleared, Restart=on-failure would only loop).
func TestBootRecovery_RAPPLY53_MissingFileIsNotFatal(t *testing.T) {
	for _, tc := range []struct{ name, failOn string }{
		{"no reload from the removed sysctl file", ""},
		{"a failing handler is not fatal", `^networkctl reload`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fsys, _, _ := newMgr(t)
			p := mgrPlan("a")
			p.AddFile("/etc/sysctl.d/90-dmz.conf", "net.ipv4.ip_forward = 1\n", plan.Component("network"), plan.Notify("reload sysctl"))
			if _, _, err := m.Apply(context.Background(), Input{Plan: p}, "d", nil, 0); err != nil {
				t.Fatal(err)
			}
			// the daemon restarts: a new manager reads the pending record
			run2 := &FakeRunner{}
			run2.On(`^systemctl is-(enabled|active) `, Result{Code: 1})
			run2.On(`^sysctl -e -p /etc/sysctl.d/90-dmz.conf`, Result{Code: 1, Stderr: "cannot open: No such file or directory"})
			if tc.failOn != "" {
				run2.On(tc.failOn, Result{Code: 1, Stderr: "boom"})
			}
			m2 := NewManager(m.Opt, fsys, run2, NewFakeClock(t0), "1", nil)
			if err := m2.RecoverAtBoot(context.Background()); err != nil {
				t.Fatalf("boot recovery stopped the daemon: %v", err)
			}
			if len(run2.Ran("sysctl -e -p")) != 0 {
				t.Errorf("sysctl reloaded from a file the rollback removed: %v", run2.Log)
			}
			if _, ok := fsys.Content(StateDir + "/pending.json"); ok {
				t.Error("the pending record stays")
			}
		})
	}
}

// TestRollback_RAPPLY53_ServiceOfAPackageTheApplyBrought (report-88, found on the bed): the apply installs kea and enables it; the rollback removes kea's
// configuration, so it does not restart kea (that fails and ended the boot rollback "with errors"), and puts the unit back as one that is neither enabled
// nor running, which is what a box without the package had.
func TestRollback_RAPPLY53_ServiceOfAPackageTheApplyBrought(t *testing.T) {
	m, _, run, clk := newMgr(t)
	// the package is absent only at the snapshot, the second look at the unit (the plan's check run is the first, and it would refuse a unit with no package
	// to install); after it the unit is there, enabled and running, as the apply leaves it
	looks := 0
	run.OnFunc(`^systemctl is-enabled kea-dhcp4`, func() Result {
		looks++
		if looks == 2 {
			return Result{Stderr: "Failed to get unit file state for kea-dhcp4.service: No such file or directory", Code: 1}
		}
		return Result{Stdout: "enabled\n"}
	})
	run.OnFunc(`^systemctl is-active kea-dhcp4`, func() Result { return Result{Stdout: "active\n"} })
	p := mgrPlan("a")
	p.AddFile("/etc/kea/kea-dhcp4.conf", "{}", plan.Component("dhcp"), plan.Notify("restart kea"))
	if _, _, err := m.Apply(context.Background(), Input{Plan: p}, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	run.Log = nil
	clk.Advance(6 * time.Minute)
	if len(run.Ran("systemctl restart kea-dhcp4.service")) != 0 {
		t.Errorf("kea restarted without its configuration: %v", run.Log)
	}
	if len(run.Ran("systemctl disable kea-dhcp4.service")) == 0 || len(run.Ran("systemctl stop kea-dhcp4.service")) == 0 {
		t.Errorf("kea not put back as not enabled and not running: %v", run.Log)
	}
}

// TestRollback_RAPPLY53_Report123_StoppedServiceIsNotRestarted (report-123, rig-fed pair run 1515): keepalived was installed and stopped before the
// apply, with the distribution's sample configuration. The rollback restores that file and must not restart keepalived (it fails on the sample's
// interface); it stops the unit the apply started.
func TestRollback_RAPPLY53_Report123_StoppedServiceIsNotRestarted(t *testing.T) {
	m, fsys, run, clk := newMgr(t)
	fsys.Put("/etc/keepalived/keepalived.conf", "! the distribution's sample\n", 0o644)
	active := false
	run.OnFunc(`^systemctl is-enabled keepalived`, func() Result { return Result{Stdout: "disabled\n", Code: 1} })
	run.OnFunc(`^systemctl is-active keepalived`, func() Result {
		if active {
			return Result{Stdout: "active\n"}
		}
		return Result{Stdout: "inactive\n", Code: 3}
	})
	p := mgrPlan("a")
	p.AddFile("/etc/keepalived/keepalived.conf", "vrrp_instance dmz {}\n", plan.Component("ha"), plan.Notify("restart keepalived"))
	p.AddService("keepalived.service", "ha", true, "started")
	if _, _, err := m.Apply(context.Background(), Input{Plan: p}, "d", nil, 0); err != nil {
		t.Fatal(err)
	}
	active = true // the apply started it
	run.Log = nil
	clk.Advance(6 * time.Minute)
	if got, _ := fsys.Content("/etc/keepalived/keepalived.conf"); got != "! the distribution's sample\n" {
		t.Errorf("keepalived.conf not restored: %q", got)
	}
	if len(run.Ran("systemctl restart keepalived.service")) != 0 {
		t.Errorf("keepalived restarted on the restored sample: %v", run.Log)
	}
}
