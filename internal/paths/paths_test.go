// SPDX-License-Identifier: GPL-2.0-only

package paths

import (
	"os"
	"testing"
)

// R-CFG-58: the guard and every reader that resolves through paths.ConfigPath get dmzd.yml (merged by config.Load) once a node.yml lies beside it.
func TestConfigPath_RCFG58_FollowsTheSplitLayout(t *testing.T) {
	root := t.TempDir()
	if got := ConfigPath(root, ""); got != root+"/etc/dmz/gateway.yml" {
		t.Errorf("legacy: %s", got)
	}
	_ = os.MkdirAll(root+"/etc/dmz", 0o755)
	_ = os.WriteFile(root+"/etc/dmz/node.yml", []byte("schema_version: 2\n"), 0o640)
	if got := ConfigPath(root, ""); got != root+"/etc/dmz/dmzd.yml" {
		t.Errorf("split: %s", got)
	}
	if got := ConfigPath(root, "/x/y.yml"); got != "/x/y.yml" {
		t.Errorf("an explicit path wins: %s", got)
	}
}
