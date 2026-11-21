// SPDX-License-Identifier: GPL-2.0-only

package installerdialog

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
)

// R-WEB-60: the dialog is reachable as `dmzctl installer dialog` and is what the installer account's login shell runs.
func TestWire_RWEB60_DialogIsInTheInstallerGroupAndTheShell(t *testing.T) {
	if installer.DialogHook == nil {
		t.Fatal("the login shell of the installer account has no dialog")
	}
	var found bool
	for _, s := range cli.Root("dmzctl").Subs {
		if s.Name == "installer" {
			for _, sub := range s.Subs {
				if sub.Name == "dialog" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("`dmzctl installer dialog` is not registered")
	}
}
