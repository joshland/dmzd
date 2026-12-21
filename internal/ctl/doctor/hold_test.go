// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"testing"
)

// R-HA-59: FAULT is a defect (AL-HA-20) unless the node is held, when it is OK and names AL-HA-35.
func TestDoctor_RHA59_HeldFaultIsOK(t *testing.T) {
	root := t.TempDir()
	w := func(rel, s string) {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("run/dmz/ha.state", "FAULT\n")
	if f := checkVRRP(root); len(f) != 1 || f[0].Level != Defect || f[0].Alert != "AL-HA-20" {
		t.Errorf("not held: %+v", f)
	}
	w("var/lib/dmz/ha/hold", "1\n")
	if f := checkVRRP(root); len(f) != 1 || f[0].Level != OK || f[0].Alert != "AL-HA-35" {
		t.Errorf("held: %+v", f)
	}
}
