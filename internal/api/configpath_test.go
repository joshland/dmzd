// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-CFG-59, R-CFG-61: a daemon started without --config on a one-file box follows the split a CLI apply makes while it runs (rig-fed-1a run 1427:
// `dmzctl converged` read the moved gateway.yml until the next restart). A daemon given --config keeps that path.
func TestService_RCFG59_FollowsTheSplitMadeWhileRunning(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/dmz")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, config.LegacyFile)
	if err := os.WriteFile(legacy, doc, 0o640); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}
	follow := &Service{ConfigPath: config.Path(env), ResolveConfig: func() string { return config.Path(env) }}
	fixed := &Service{ConfigPath: config.Path(env)}
	for _, s := range []*Service{follow, fixed} {
		if _, err := s.currentModel(); err != nil {
			t.Fatalf("before the split: %v", err)
		}
	}
	// the split of R-CFG-61, as the first apply does it: node.yml and dmzd.yml, the old file moved aside
	node, shared, err := config.Split(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, config.NodeFile), node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, config.MainFile), shared, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(legacy, legacy+".bak"); err != nil {
		t.Fatal(err)
	}
	if got := follow.configPath(); filepath.Base(got) != config.MainFile {
		t.Errorf("after the split the daemon reads %s, want %s", got, config.MainFile)
	}
	if _, err := follow.currentModel(); err != nil {
		t.Errorf("after the split the daemon cannot read the document: %v", err)
	}
	if got := fixed.configPath(); got != legacy {
		t.Errorf("an explicit --config moved: %s", got)
	}
}
