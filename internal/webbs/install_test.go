// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestInstall_ReplaceKeepsACopy_RWEBBS2 checks that an install writes the validated draft, refuses to replace without --replace, and
// keeps the replaced file in the backup directory.
func TestInstall_ReplaceKeepsACopy_RWEBBS2(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "gateway.yml")
	b, _, err := Draft(goodForm())
	if err != nil || b == nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, b, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "etc", "gateway.yml")
	backup := filepath.Join(dir, "backup")
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)

	if err := Install(src, target, backup, false, now); err != nil {
		t.Fatalf("first install: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(b) {
		t.Fatal("installed file differs from the draft")
	}
	fi, _ := os.Stat(target)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want 0640", fi.Mode().Perm())
	}

	other := goodForm()
	other.Hostname = "fw-b"
	b2, _, _ := Draft(other)
	if err := os.WriteFile(src, b2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(src, target, backup, false, now); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("replace without --replace: %v", err)
	}
	if err := Install(src, target, backup, true, now); err != nil {
		t.Fatalf("replace: %v", err)
	}
	kept, err := os.ReadDir(backup)
	if err != nil || len(kept) != 1 {
		t.Fatalf("backup: %v, %d files", err, len(kept))
	}
	old, _ := os.ReadFile(filepath.Join(backup, kept[0].Name()))
	if string(old) != string(b) {
		t.Fatal("backup is not the replaced file")
	}
}

// TestInstall_RefusesAnInvalidDraft_RWEBBS2: a draft the validator rejects never reaches the target.
func TestInstall_RefusesAnInvalidDraft_RWEBBS2(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "gateway.yml")
	if err := os.WriteFile(src, []byte("hostname: fw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "gateway.yml.target")
	if err := Install(src, target, filepath.Join(dir, "b"), false, time.Now()); err == nil {
		t.Fatal("invalid draft installed")
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("target was written")
	}
}
