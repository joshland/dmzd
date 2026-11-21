// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-DOC-7: a critical finding while an emergency listener is open, naming the address, the source network and the time left; nothing when it is closed.
func TestDoctor_RDOC7_EmergencyListenerOpenIsCritical(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	if fs := checkEmergency(root, now); len(fs) != 0 {
		t.Fatalf("closed: %+v", fs)
	}
	p := filepath.Join(root, paths.EmergencyFile)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	st := `{"open":true,"iface":"eth0","address":"203.0.113.5","from":"198.51.100.0/24","port":8443,"started":"2026-11-21T09:55:00Z","expires":"2026-11-21T10:10:00Z"}`
	if err := os.WriteFile(p, []byte(st), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := checkEmergency(root, now)
	if len(fs) != 1 || fs[0].Level != Defect {
		t.Fatalf("open: %+v", fs)
	}
	for _, want := range []string{"CRITICAL", "203.0.113.5", "198.51.100.0/24", "10 min"} {
		if !strings.Contains(fs[0].Text, want) {
			t.Errorf("text lacks %q: %s", want, fs[0].Text)
		}
	}
}
