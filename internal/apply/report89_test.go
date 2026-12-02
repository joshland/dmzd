// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestCheck_RAPPLY49_UninstalledServiceIsNotAFailure (report-89): in check mode a unit that does not exist because its package is missing, and the
// apply would install that package, is a change ("would enable" and "would start"), not "Could not find the requested service"; the check exits cleanly so
// that the daemon's apply, which starts with it (its plan is a check run), goes on and installs. With no package to install the unit is still missing and
// still an error.
func TestCheck_RAPPLY49_UninstalledServiceIsNotAFailure(t *testing.T) {
	started := "started"
	for _, tc := range []struct {
		name    string
		missing string // what rpm -q reports
		wantErr bool
	}{
		{"package missing: would install and start", "package kea is not installed\n", false},
		{"nothing to install: the unit is really missing", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{Packages: []string{"kea"}}
			p.Services = append(p.Services, plan.Service{Name: "kea-dhcp4.service", Component: "dhcp", Enabled: true, State: &started})
			e, _, run := newEnv(t, p, Extras{}, func(o *Options) { o.ManagePackages = true; o.OSFamily = "Fedora"; o.Check = true })
			code := 0
			if tc.missing != "" {
				code = 1
			}
			run.On(`^rpm -q `, Result{Stdout: tc.missing, Code: code})
			run.On(`^systemctl is-enabled kea-dhcp4.service`, Result{Stderr: "Failed to get unit file state for kea-dhcp4.service: No such file or directory", Code: 1})
			rep, err := e.Apply(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			all := strings.Join(rep.Changes, "\n")
			if !strings.Contains(all, "would enable kea-dhcp4.service") || !strings.Contains(all, "would start kea-dhcp4.service") {
				t.Errorf("the install and start are reported: %v", rep.Changes)
			}
			if len(run.Ran("dnf ")) != 0 || len(run.Ran("runuser")) != 0 {
				t.Errorf("check mode ran something: %v", run.Log)
			}
		})
	}
}
