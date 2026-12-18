// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-SEC-55: the demo starts only as an ordinary user on a machine without dmzd: not as root, not where /etc/dmz or /run/dmz exists, not beside a
// running dmzd; each refusal says why.
func TestRefuseOnABox_RSEC55_RootInstalledOrRunning(t *testing.T) {
	mk := func(t *testing.T, files ...string) string {
		root := t.TempDir()
		for _, f := range files {
			name, content, _ := strings.Cut(f, "=")
			p := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if content == "/" {
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	tests := []struct {
		name  string
		euid  int
		files []string
		want  string // "" runs
	}{
		{"a workstation user", 1000, []string{"proc/42/comm=bash\n"}, ""},
		{"root", 0, nil, "as root"},
		{"dmzd's configuration", 1000, []string{"etc/dmz=/"}, "/etc/dmz exists"},
		{"dmzd's runtime folder", 1000, []string{"run/dmz=/"}, "/run/dmz exists"},
		{"a running dmzd", 1000, []string{"proc/42/comm=bash\n", "proc/77/comm=dmzd\n"}, "running dmzd"},
		{"dmzd-uidemo itself is not dmzd", 1000, []string{"proc/77/comm=dmzd-uidemo\n"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := refuseOnABox(tc.euid, mk(t, tc.files...))
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
