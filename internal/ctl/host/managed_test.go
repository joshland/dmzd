// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-CLI-54, report-51: a box counts as managed by dmzd only after a confirmed takeover. A fresh Arch install with systemd-networkd running and no
// NetworkManager has the same units, and bootstrap took it for a taken-over box and skipped the takeover (dmzd-0, 2026-11-23).
func TestManaged_RCLI54_NeedsAConfirmedTakeover(t *testing.T) {
	for _, tc := range []struct {
		name, status         string
		timer                bool
		managed, wantPending bool
	}{
		{"fresh networkd install, no takeover ever ran", "", false, false, false},
		{"takeover done, waiting for its confirm", `{"state":"done"}`, true, false, true},
		{"takeover rolled back", `{"state":"rolled-back"}`, false, false, false},
		{"takeover failed", `{"state":"failed"}`, false, false, false},
		{"corrupt status file", `{`, false, false, false},
		{"takeover confirmed", `{"state":"confirmed"}`, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.run.On(`^systemctl is-active NetworkManager`, apply.Result{Stdout: "inactive\n", Code: 3})
			e.run.On(`^systemctl is-enabled NetworkManager`, apply.Result{Stdout: "not-found\n", Code: 1})
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
			if tc.timer {
				e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
			} else {
				e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
			}
			if tc.status != "" {
				p := filepath.Join(e.root, "var/lib/dmz/takeover-status.json")
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, []byte(tc.status), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			managed, pending := Managed(newCtx(e))
			if managed != tc.managed || pending != tc.wantPending {
				t.Errorf("Managed = %v, %v; want %v, %v", managed, pending, tc.managed, tc.wantPending)
			}
		})
	}
}
