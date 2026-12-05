// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestManager_RCFG59_ConfigDocument: the document the confirm records (R-CLI-61) is node.yml and dmzd.yml merged when node.yml exists, else gateway.yml.
func TestManager_RCFG59_ConfigDocument(t *testing.T) {
	const one = "hostname: fw-a\nfirewall: {lan_to_wan: allow}\n"
	node, shared, err := config.Split([]byte(one))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := config.Merge(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"legacy", map[string]string{"/etc/dmz/gateway.yml": one}, one},
		{"split", map[string]string{"/etc/dmz/node.yml": string(node), "/etc/dmz/dmzd.yml": string(shared)}, string(merged)},
		{"split wins over a leftover gateway.yml", map[string]string{"/etc/dmz/gateway.yml": "stale: true\n", "/etc/dmz/node.yml": string(node), "/etc/dmz/dmzd.yml": string(shared)}, string(merged)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := NewMemFS()
			_ = fsys.MkdirAll("/etc/dmz")
			for p, c := range tc.files {
				if err := fsys.WriteFile(p, []byte(c), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			m := &Manager{FS: fsys}
			got, err := m.configDocument()
			if err != nil || string(got) != tc.want {
				t.Errorf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
