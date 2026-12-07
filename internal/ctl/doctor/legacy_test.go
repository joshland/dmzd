// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Q-CFG-13 (option C), report-101: the doctor shows a gateway.yml beside node.yml as the row config.legacy: a defect while it is newer than node.yml
// (every apply refuses), a warning while it is older (a leftover), nothing without one.
func TestCheckZones_QCFG13_LegacyRow(t *testing.T) {
	one, err := testutil.ReadExample(filepath.Join(exampleDir(t), "vip-ha", "node-a.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		legacy time.Duration
		want   Level
		rows   int
	}{
		{"none", 0, OK, 0},
		{"newer: a defect", time.Hour, Defect, 1},
		{"older: a warning", -time.Hour, Warn, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			node, shared, err := config.Split(one)
			if err != nil {
				t.Fatal(err)
			}
			np := filepath.Join(dir, config.NodeFile)
			_ = os.WriteFile(np, node, 0o640)
			_ = os.WriteFile(filepath.Join(dir, config.MainFile), shared, 0o640)
			base := time.Now().Add(-24 * time.Hour)
			_ = os.Chtimes(np, base, base)
			if c.legacy != 0 {
				g := filepath.Join(dir, config.LegacyFile)
				_ = os.WriteFile(g, one, 0o640)
				_ = os.Chtimes(g, base.Add(c.legacy), base.Add(c.legacy))
			}
			var rows []Finding
			for _, f := range checkZones(filepath.Join(dir, config.MainFile)) {
				if f.Check == "config.legacy" {
					rows = append(rows, f)
				}
			}
			if len(rows) != c.rows || (c.rows == 1 && rows[0].Level != c.want) {
				t.Errorf("rows %+v, want %d of level %v", rows, c.rows, c.want)
			}
		})
	}
}
