// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// TestInstall_RCLI57_RefusesOnATerraformManagedBox: `dmzd-webbs install` changes nothing while the marker exists, names the way out, and works again after
// the release.
func TestInstall_RCLI57_RefusesOnATerraformManagedBox(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DMZ_ROOT", root)
	b, _, err := Draft(standalone())
	if err != nil || b == nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "draft.yml")
	if err := os.WriteFile(src, b, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "etc", "gateway.yml")
	now := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	if err := managed.Write(root, now); err != nil {
		t.Fatal(err)
	}
	err = Install(src, target, filepath.Join(root, "backup"), false, now)
	if err == nil || !strings.Contains(err.Error(), "Terraform-managed") || !strings.Contains(err.Error(), "dmzctl unmanage") {
		t.Fatalf("install on a managed box: %v", err)
	}
	if _, err := os.Stat(target); err == nil {
		t.Error("the target was written")
	}
	if err := managed.Release(root, now); err != nil {
		t.Fatal(err)
	}
	if err := Install(src, target, filepath.Join(root, "backup"), false, now); err != nil {
		t.Errorf("after the release: %v", err)
	}
}

// TestEdit_RCLI57_SaveRefusesOnATerraformManagedBox: the editor's save writes nothing and says why.
func TestEdit_RCLI57_SaveRefusesOnATerraformManagedBox(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DMZ_ROOT", root)
	if err := managed.Write(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	f := newFlow(t, 3)
	f.login("testcode")
	good := editYAML(t, standalone())
	rec := f.do(http.MethodPost, "/edit/save", url.Values{"yaml": {good}}, nil)
	body := rec.Body.String()
	if !strings.Contains(body, "Terraform-managed") || strings.Contains(body, "Saved") {
		t.Errorf("save on a managed box:\n%.600s", body)
	}
}
