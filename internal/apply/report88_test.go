// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"testing"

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
