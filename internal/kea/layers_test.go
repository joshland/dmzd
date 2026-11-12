// SPDX-License-Identifier: GPL-2.0-only

package kea

import (
	"os/exec"
	"strings"
	"testing"
)

// TestLayers_RA7_NoDaemonPackageImportsACommandPackage: a package outside internal/ctl and cmd never imports one below internal/ctl (A-7), so the daemons
// do not depend on the CLI's commands.
func TestLayers_RA7_NoDaemonPackageImportsACommandPackage(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", "../...").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	const mod = "git.ashbyte.com/Firewallers/dmzd/"
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], mod+"internal/ctl") || strings.HasPrefix(f[0], mod+"cmd/") {
			continue
		}
		for _, imp := range f[1:] {
			if strings.HasPrefix(imp, mod+"internal/ctl/") {
				t.Errorf("%s imports %s", f[0], imp)
			}
		}
	}
}
