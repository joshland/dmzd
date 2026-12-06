// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// TestProvisionListen_RSEC48_OnlyInAnOpenWindowWithTheTokenFile: the provisioning listener serves 127.0.0.1:8443 only while the provisioning state names a
// window that has not ended and the webbs token file exists; anything else closes it.
func TestProvisionListen_RSEC48_OnlyInAnOpenWindowWithTheTokenFile(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		state  string // "" = no file
		tokens bool
		want   string
	}{
		{"off", "", true, ""},
		{"on, token file", `{"expires":"2026-12-06T13:00:00Z"}`, true, paths.ProvisionAPIListen},
		{"on, no token file", `{"expires":"2026-12-06T13:00:00Z"}`, false, ""},
		{"expired", `{"expires":"2026-12-06T11:59:59Z"}`, true, ""},
		{"unreadable state", `{`, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "var/lib/dmz"), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				if err := os.WriteFile(filepath.Join(root, paths.ProvisionState), []byte(tc.state), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.tokens {
				if err := os.WriteFile(filepath.Join(root, paths.ProvisionTokens), []byte("[]"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := provisionListen(root, now); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
