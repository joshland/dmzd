// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/applied"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-CLI-61: on a Terraform-managed box the drift finding says the next apply overwrites the hand edit, and gives no `dmzctl apply` advice.
func TestDoctor_RCLI61_ManagedBoxDriftWording(t *testing.T) {
	for _, marker := range []bool{false, true} {
		root := t.TempDir()
		cfg := filepath.Join(root, "etc/dmz/gateway.yml")
		_ = os.MkdirAll(filepath.Dir(cfg), 0o755)
		_ = os.WriteFile(cfg, []byte("a: 1\n"), 0o644)
		if err := applied.Write(cfg, paths.RP(root, applied.File), time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(cfg, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
		_ = os.WriteFile(cfg, []byte("a: 2\n"), 0o644)
		if marker {
			mp := paths.RP(root, managed.Marker)
			_ = os.MkdirAll(filepath.Dir(mp), 0o755)
			_ = os.WriteFile(mp, []byte(`{"by":"terraform","since":"2026-11-01T00:00:00Z"}`), 0o644)
		}
		fs := checkApplied(Env{Root: root, ConfigPath: cfg})
		if len(fs) != 1 {
			t.Fatalf("marker=%v: %v", marker, fs)
		}
		txt := fs[0].Text
		if marker {
			if !strings.Contains(txt, "the configuration was changed by hand on ") || !strings.Contains(txt, "this box is Terraform-managed, so the next apply will overwrite it: change it in Terraform, or release the box with dmzctl unmanage") || strings.Contains(txt, "dmzctl apply") {
				t.Errorf("managed wording: %s", txt)
			}
		} else if !strings.Contains(txt, "dmzctl apply --check") || strings.Contains(txt, "Terraform") {
			t.Errorf("default wording: %s", txt)
		}
	}
}
