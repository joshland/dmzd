// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// splitService is newService with the document on disk in the split layout (node.yml and dmzd.yml); it returns the paths of the two.
func splitService(t *testing.T) (*Service, string, string) {
	t.Helper()
	s, cfg := newService(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(cfg)
	np, mp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
	if err := os.WriteFile(np, node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, shared, 0o640); err != nil {
		t.Fatal(err)
	}
	s.ConfigPath = mp
	return s, np, mp
}

// TestConfirm_RCFG60_SavesTheSharedPartAndNeverTheNodeFile: with the split layout the daemon reads the merged document, and the confirmed document is written
// to dmzd.yml; a document that changes a node key is not saved and node.yml stays as it was.
func TestConfirm_RCFG60_SavesTheSharedPartAndNeverTheNodeFile(t *testing.T) {
	tests := []struct {
		name      string
		change    func(doc string) string
		wantSaved bool
	}{
		{"shared key", func(d string) string {
			return strings.Replace(d, "lan_to_local: [ssh, dhcp, dns, icmp]", "lan_to_local: [ssh, dhcp, dns]", 1)
		}, true},
		{"node key", func(d string) string { return strings.Replace(d, "hostname: fw-a", "hostname: fw-z", 1) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, np, mp := splitService(t)
			if errs := s.Validate(nil); len(errs) != 0 {
				t.Fatalf("the merged document on disk is not valid: %v", errs)
			}
			nodeBefore, _ := os.ReadFile(np)
			merged, err := config.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			doc := tc.change(string(merged))
			if doc == string(merged) {
				t.Fatal("the test change did not change the document")
			}
			p, _, err := s.Apply(context.Background(), ApplyRequest{Document: doc, Save: true, WindowMinutes: 1})
			if err != nil {
				t.Fatal(err)
			}
			err = s.Confirm(context.Background(), p.ID)
			if (err == nil) != tc.wantSaved {
				t.Errorf("confirm error = %v, want saved %v", err, tc.wantSaved)
			}
			if got, _ := os.ReadFile(np); string(got) != string(nodeBefore) {
				t.Errorf("node.yml changed:\n%s", got)
			}
			got, _ := config.ReadFile(mp)
			if (string(got) == doc) != tc.wantSaved {
				t.Errorf("the saved document equals the applied one = %v, want %v", string(got) == doc, tc.wantSaved)
			}
		})
	}
}
