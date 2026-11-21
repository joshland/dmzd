// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// TestManaged_RCLI57_WhichCommandsRefuse: on a Terraform-managed box apply and every editing command (Edit, EditWith) refuse before reading or changing
// anything, with the marker and the way out; --check and --dry-run (read-only) are not refused; with no marker nothing changes.
func TestManaged_RCLI57_WhichCommandsRefuse(t *testing.T) {
	mut := func(m *config.Map) (string, error) { m.Set("hostname", "edited"); return "set", nil }
	cases := []struct {
		name    string
		managed bool
		run     func(c *Ctx, cfg string) int
		refused bool
	}{
		{"apply", true, func(c *Ctx, cfg string) int { return ApplyConfig(c, cfg, ApplyOpts{}) }, true},
		{"apply --check", true, func(c *Ctx, cfg string) int { return ApplyConfig(c, cfg, ApplyOpts{Check: true}) }, false},
		{"edit", true, func(c *Ctx, cfg string) int { return runEdit(c, cfg, mut, "--no-apply") }, true},
		{"edit --dry-run", true, func(c *Ctx, cfg string) int { return runEdit(c, cfg, mut, "--dry-run") }, false},
		{"edit with", true, func(c *Ctx, cfg string) int { return runEditWith(c, cfg, mut, "--no-apply") }, true},
		{"apply, not managed", false, func(c *Ctx, cfg string) int { return ApplyConfig(c, cfg, ApplyOpts{}) }, false},
		{"edit, not managed", false, func(c *Ctx, cfg string) int { return runEdit(c, cfg, mut, "--no-apply") }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := filepath.Join(root, "gateway.yml")
			const doc = "hostname: fw\n"
			_ = os.WriteFile(cfg, []byte(doc), 0o644)
			if tc.managed {
				_ = managed.Write(root, time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC))
			}
			c, _, errb, _ := testCtx()
			c.Env = func(k string) string {
				if k == "DMZ_ROOT" {
					return root
				}
				return ""
			}
			rc := tc.run(c, cfg)
			got := errb.String()
			if tc.refused {
				if rc != 1 || !strings.Contains(got, "Terraform-managed") || !strings.Contains(got, "dmzctl unmanage") {
					t.Errorf("rc %d, stderr %q", rc, got)
				}
				if b, _ := os.ReadFile(cfg); string(b) != doc {
					t.Errorf("the file changed: %q", b)
				}
				return
			}
			if strings.Contains(got, "Terraform-managed") {
				t.Errorf("refused: %q", got)
			}
		})
	}
}

func runEdit(c *Ctx, cfg string, m Mutation, flag string) int {
	spec := &Spec{Name: "dmzctl", Flags: append(EditFlags(), &Flag{Names: []string{"-c"}, Dest: "config", Kind: String}),
		Run: func(c *Ctx, a *Args) int { return Edit(c, a, m) }}
	return Execute(c, spec, []string{"-c", cfg, flag})
}

func runEditWith(c *Ctx, cfg string, m Mutation, flag string) int {
	spec := &Spec{Name: "dmzctl", Flags: append(EditFlags(), &Flag{Names: []string{"-c"}, Dest: "config", Kind: String}),
		Run: func(c *Ctx, a *Args) int {
			return EditWith(c, a, m, func(*Ctx, string, *config.Map) int { return 0 })
		}}
	return Execute(c, spec, []string{"-c", cfg, flag})
}
