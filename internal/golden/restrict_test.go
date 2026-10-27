// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestRestrict checks the per-component filter of the render harness on a real golden directory.
func TestRestrict(t *testing.T) {
	saved := Implemented
	defer func() { Implemented = saved }()
	Implemented = map[string]bool{"hold": true}
	want, err := readDir(filepath.Join(refDir(), "golden", "gateway-standalone"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := restrict(want)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 { // nftables.hold, the nftables.service drop-in, plan.json
		t.Errorf("restricted to hold: %d files, want 3: %v", len(got), sortedKeys(got))
	}
	if !strings.Contains(string(got["plan.json"]), `"component": "hold"`) || strings.Contains(string(got["plan.json"]), `"network"`) ||
		strings.Contains(string(got["plan.json"]), "packages") {
		t.Errorf("plan.json not restricted:\n%s", got["plan.json"])
	}
}
