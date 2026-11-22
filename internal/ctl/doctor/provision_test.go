// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R-CLI-73: a warning while provisioning mode is on, naming the expiry; nothing when it is off.
func TestDoctor_RCLI73_ProvisioningModeIsAWarning(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	if fs := checkProvision(root, now); len(fs) != 0 {
		t.Fatalf("off: %+v", fs)
	}
	p := filepath.Join(root, "var/lib/dmz/provision.json")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(`{"expires":"2026-11-23T09:00:00Z","address":"10.9.0.5"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := checkProvision(root, now)
	if len(fs) != 1 || fs[0].Level != Warn || fs[0].Text != "provisioning mode is on until 2026-11-23T09:00:00Z: dmzctl provision off when the box is configured" {
		t.Fatalf("on: %+v", fs)
	}
	if fs := checkProvision(root, now.Add(48*time.Hour)); len(fs) != 1 || !strings.Contains(fs[0].Text, "past its expiry") {
		t.Errorf("expired: %+v", fs)
	}
}
