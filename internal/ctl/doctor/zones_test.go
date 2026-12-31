// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CFG-62 (Q-CFG-12): a zone whose dhcp is in both node.yml and dmzd.yml is a doctor warning; a dhcp only in node.yml (a box split before) is read
// without one.
func TestCheckZones_RCFG62_DhcpInBothFilesIsAWarning(t *testing.T) {
	node := "schema_version: 2\nlan:\n  - name: lan\n    address: 10.20.0.2/24\n    dhcp: {range: [10.20.0.50, 10.20.0.60]}\n"
	for _, tc := range []struct {
		name, shared string
		want         int
	}{
		{"node.yml copy only", "schema_version: 2\n", 0},
		{"dmzd.yml only", "schema_version: 2\nzones:\n  lan:\n    dhcp: {}\n", 0},
		{"both", "schema_version: 2\nzones:\n  lan:\n    dhcp: {range: [10.20.0.100, 10.20.0.199]}\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			n := node
			if tc.name == "dmzd.yml only" {
				n = strings.Replace(node, "    dhcp: {range: [10.20.0.50, 10.20.0.60]}\n", "", 1)
			}
			_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(n), 0o640)
			_ = os.WriteFile(filepath.Join(dir, "dmzd.yml"), []byte(tc.shared), 0o640)
			got := checkZones(filepath.Join(dir, "dmzd.yml"))
			if len(got) != tc.want {
				t.Fatalf("findings %v, want %d", got, tc.want)
			}
			for _, f := range got {
				if f.Check != "config.zones" || f.Level != Warn || !strings.Contains(f.Text, "zone lan") {
					t.Errorf("finding %+v", f)
				}
			}
		})
	}
}

// TestCheckZones_RCFG63_HATimingInBothFilesIsAWarning: an HA timing value in both node.yml and dmzd.yml's ha_timing is a warning on its own row.
func TestCheckZones_RCFG63_HATimingInBothFilesIsAWarning(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte("schema_version: 2\nha:\n  role: primary\n  takeback: {mode: delay, delay: 300}\n"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "dmzd.yml"), []byte("schema_version: 2\nha_timing:\n  takeback: {delay: 120}\n"), 0o640)
	got := checkZones(filepath.Join(dir, "dmzd.yml"))
	if len(got) != 1 || got[0].Check != "config.ha_timing" || got[0].Level != Warn || !strings.Contains(got[0].Text, "ha.takeback.delay") {
		t.Errorf("findings %+v", got)
	}
}

// TestCheckZones_RCFG66_HASharedInBothFilesIsAWarning: ha.vip in both node.yml and dmzd.yml's ha_shared is a warning on its own row.
func TestCheckZones_RCFG66_HASharedInBothFilesIsAWarning(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte("schema_version: 2\nha:\n  role: primary\n  vip: {lan: 10.0.0.1/24}\n"), 0o640)
	_ = os.WriteFile(filepath.Join(dir, "dmzd.yml"), []byte("schema_version: 2\nha_shared:\n  vip: {lan: 10.0.0.2/24}\n"), 0o640)
	got := checkZones(filepath.Join(dir, "dmzd.yml"))
	if len(got) != 1 || got[0].Check != "config.ha_shared" || got[0].Level != Warn || !strings.Contains(got[0].Text, "ha.vip") {
		t.Errorf("findings %+v", got)
	}
}

// TestCheckUpgrade_RMIG28_PendingStepsAreWarnings (Q-CFG-19): a split box at schema 2 has the schema 3 step pending (a warning naming `dmzctl migrate
// upgrade`); a links: in dmzd.yml is a manual step named with its command; at schema 3 nothing; a newer schema is a defect.
func TestCheckUpgrade_RMIG28_PendingStepsAreWarnings(t *testing.T) {
	node := "schema_version: %d\nhostname: fw\nlan:\n  name: lan0\n  address: 10.20.0.1/24\n"
	main := "schema_version: %d\nfirewall:\n  lan_to_wan: allow\n"
	for _, tc := range []struct {
		name   string
		schema int
		extra  string
		want   []string
		level  Level
	}{
		{"schema 2", 2, "", []string{"schema_version: 3", "dmzctl migrate upgrade"}, Warn},
		{"links in dmzd.yml", 3, "links:\n  - {name: lan0, kind: ethernet, match: {name: ens9}}\n", []string{"run dmzctl links legacy"}, Warn},
		{"schema 3", 3, "", nil, Warn},
		{"a newer schema", 4, "", []string{"the schema of a newer dmzd"}, Defect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(fmt.Sprintf(node, tc.schema)), 0o640)
			_ = os.WriteFile(filepath.Join(dir, "dmzd.yml"), []byte(fmt.Sprintf(main, tc.schema)+tc.extra), 0o640)
			got := checkUpgrade(filepath.Join(dir, "dmzd.yml"))
			if len(tc.want) == 0 {
				if len(got) != 0 {
					t.Errorf("want nothing, got %+v", got)
				}
				return
			}
			if len(got) == 0 || got[0].Check != "config.upgrade" || got[0].Level != tc.level {
				t.Fatalf("got %+v", got)
			}
			for _, w := range tc.want {
				found := false
				for _, f := range got {
					found = found || strings.Contains(f.Text, w)
				}
				if !found {
					t.Errorf("no finding says %q: %+v", w, got)
				}
			}
		})
	}
}
