// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// TestDoctor_RDNSN13_HookBinary: with lease names on, a missing or non-executable /usr/share/kea/scripts/kea-leaselink is a defect (AL-DNSN-1); without lease names
// the check says nothing.
func TestDoctor_RDNSN13_HookBinary(t *testing.T) {
	ex, err := os.ReadFile(filepath.Join(exampleDir(t), "..", "reference", "examples", "gateway-dns.yml"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, doc string) (string, string) {
		root := t.TempDir()
		cfg := filepath.Join(root, "gateway.yml")
		if err := os.WriteFile(cfg, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return root, cfg
	}
	root, cfg := write(t, "schema_version: 2\n"+string(ex))
	m, err := status.LoadModel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if fs := checkHook(root, m); len(fs) != 1 || fs[0].Level != Defect || fs[0].Alert != "AL-DNSN-1" {
		t.Fatalf("missing binary: %+v", fs)
	}
	bin := filepath.Join(root, paths.KeaHookBinary)
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fs := checkHook(root, m); len(fs) != 1 || fs[0].Alert != "AL-DNSN-1" {
		t.Fatalf("not executable: %+v", fs)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if fs := checkHook(root, m); len(fs) != 1 || fs[0].Level != OK {
		t.Fatalf("installed: %+v", fs)
	}
	root1, cfg1 := write(t, string(ex)) // schema 1: no lease names
	m1, err := status.LoadModel(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	if fs := checkHook(root1, m1); len(fs) != 0 {
		t.Fatalf("schema 1 reports %+v", fs)
	}
}
