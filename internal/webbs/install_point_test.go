// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

// R-CLI-55: an install of the node's gateway.yml takes a restore point first, holding the file it replaces.
func TestInstall_RCLI55_TakesARestorePoint(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DMZ_ROOT", root)
	b, _, err := Draft(standalone())
	if err != nil || b == nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(src, b, 0o600); err != nil {
		t.Fatal(err)
	}
	target := paths.RP(root, paths.Config)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old: config\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	if err := Install(src, target, filepath.Join(root, "backup"), true, now); err != nil {
		t.Fatal(err)
	}
	ps, _ := restorepoint.List(root)
	if len(ps) != 1 || ps[0].Reason != "install" {
		t.Fatalf("points %+v", ps)
	}
	old, err := ps[0].GatewayYML(root)
	if err != nil || string(old) != "old: config\n" {
		t.Errorf("the point holds the replaced file: %q %v", old, err)
	}
}
