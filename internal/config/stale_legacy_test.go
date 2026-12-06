// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Q-CFG-13 (option C), report-101: with the split layout in force a gateway.yml beside node.yml is never read. One newer than node.yml is an edit made
// after the split that someone expects to take effect: reading the configuration refuses, naming both files and the way out. One older is a leftover: the
// split files are read and a warning names it. Without a gateway.yml, or outside the split layout, nothing changes.
func TestReadFile_QCFG13_GatewayYmlBesideNodeYml(t *testing.T) {
	for _, c := range []struct {
		name     string
		legacy   time.Duration // the gateway.yml's age relative to node.yml (positive: newer); 0 = no gateway.yml
		wantErr  bool
		wantWarn bool
	}{
		{"no gateway.yml", 0, false, false},
		{"a gateway.yml newer than node.yml is refused", time.Hour, true, false},
		{"a gateway.yml older than node.yml is a warning", -time.Hour, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, path := layout(t)
			node := filepath.Join(dir, NodeFile)
			base := time.Now().Add(-24 * time.Hour)
			_ = os.Chtimes(node, base, base)
			if c.legacy != 0 {
				g := filepath.Join(dir, LegacyFile)
				_ = os.WriteFile(g, []byte(oneFile), 0o640)
				_ = os.Chtimes(g, base.Add(c.legacy), base.Add(c.legacy))
			}
			_, warns, err := ReadFileWarn(path)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want an error: %v", err, c.wantErr)
			}
			if err != nil && !(strings.Contains(err.Error(), LegacyFile) && strings.Contains(err.Error(), NodeFile) && strings.Contains(err.Error(), "dmzctl migrate split")) {
				t.Errorf("the refusal names both files and the way out: %v", err)
			}
			warned := false
			for _, w := range warns {
				if strings.Contains(w, LegacyFile) && strings.Contains(w, "not read") {
					warned = true
				}
			}
			if warned != c.wantWarn {
				t.Errorf("warned = %v, want %v: %q", warned, c.wantWarn, warns)
			}
		})
	}
	// a one-file box reads its gateway.yml as before
	dir := t.TempDir()
	g := filepath.Join(dir, LegacyFile)
	_ = os.WriteFile(g, []byte(oneFile), 0o640)
	if _, w, err := ReadFileWarn(g); err != nil || len(w) != 0 {
		t.Errorf("a one-file box: %v %q", err, w)
	}
}
