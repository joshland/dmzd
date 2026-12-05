// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestInstall_ReplaceKeepsACopy_RWEB8 checks that an install writes the validated draft, refuses to replace without --replace, and
// keeps the replaced file in the backup directory.
func TestInstall_ReplaceKeepsACopy_RWEB8(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "gateway.yml")
	b, _, err := Draft(standalone())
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

	other := standalone()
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

// TestInstall_RefusesAnInvalidDraft_RWEB8: a draft the validator rejects never reaches the target.
func TestInstall_RefusesAnInvalidDraft_RWEB8(t *testing.T) {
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

// R-WEB-8 (owner field test 2026-11-20): the install says nothing is deployed and how to deploy and to change the configuration later.
func TestInstall_RWEB8_NextStepsSayHowToDeployAndChange(t *testing.T) {
	n := InstallNextSteps()
	for _, want := range []string{"Nothing is deployed", "dmzctl bootstrap", "dmzctl host takeover --rename-links", "dmzctl apply --check", "dmzctl apply", Target, "do not edit them by hand"} {
		if !strings.Contains(n, want) {
			t.Errorf("lacks %q:\n%s", want, n)
		}
	}
}

// R-CLI-101 (bed V5): after the takeover a box has node.yml and dmzd.yml; installing the full one-file draft with --replace replaces the pair (split), keeps both
// old files, and without --replace changes nothing.
func TestInstall_RCLI101_ReplacesTheTwoFileConfiguration(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DMZ_ROOT", root)
	b, _, err := Draft(standalone())
	if err != nil || b == nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "draft.yml")
	_ = os.WriteFile(src, b, 0o600)
	dir := filepath.Join(root, "etc", "dmz")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte("schema_version: 2\nhostname: old\n"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "dmzd.yml"), []byte("schema_version: 2\nfirewall: {}\n"), 0o640)
	target := filepath.Join(dir, "gateway.yml")
	backup := filepath.Join(root, "backup")
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	if err := Install(src, target, backup, false, now); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("without --replace: %v", err)
	}
	if n, _ := os.ReadFile(filepath.Join(dir, "node.yml")); !strings.Contains(string(n), "hostname: old") {
		t.Error("a refusal changes nothing")
	}
	if err := Install(src, target, backup, true, now); err != nil {
		t.Fatal(err)
	}
	n, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
	m, _ := os.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if !strings.Contains(string(n), "wan:") || strings.Contains(string(n), "hostname: old") || !strings.Contains(string(m), "firewall:") {
		t.Errorf("the draft is split into the pair:\nnode.yml\n%s\ndmzd.yml\n%s", n, m)
	}
	if _, err := os.Stat(target); err == nil {
		t.Error("no gateway.yml is written beside the pair")
	}
	baks, _ := filepath.Glob(filepath.Join(backup, "*"))
	if len(baks) != 2 {
		t.Errorf("both old files are kept: %v", baks)
	}
}
