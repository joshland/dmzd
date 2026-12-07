// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSplit_RCFG63_TimingGoesToHATiming: the split of every example that sets HA timing values puts ha.damping and ha.takeback.{delay, period} under
// dmzd.yml's ha_timing, leaves takeback's other keys in node.yml's ha, and the merge gives the original document back.
func TestSplit_RCFG63_TimingGoesToHATiming(t *testing.T) {
	for _, ex := range []string{"gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", ex+".yml"))
		if err != nil {
			t.Fatal(err)
		}
		node, shared, err := Split(b)
		if err != nil {
			t.Fatal(err)
		}
		nd, err1 := Parse(node)
		sd, err2 := Parse(shared)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		nha, _ := nd.(*Map).Get("ha")
		if _, ok := nha.(*Map).Get("damping"); ok {
			t.Errorf("%s: node.yml keeps ha.damping", ex)
		}
		if tb, ok := nha.(*Map).Get("takeback"); ok {
			for _, k := range []string{"delay", "period"} {
				if _, ok := tb.(*Map).Get(k); ok {
					t.Errorf("%s: node.yml keeps ha.takeback.%s", ex, k)
				}
			}
		}
		if _, ok := sd.(*Map).Get(HATimingKey); !ok && (strings.Contains(string(b), "damping:") || strings.Contains(string(b), "delay:")) {
			t.Errorf("%s: dmzd.yml has no %s:\n%s", ex, HATimingKey, shared)
		}
		merged, warns, err := MergeWarn(node, shared)
		if err != nil || len(warns) != 0 {
			t.Fatalf("%s: merge: %v %v", ex, err, warns)
		}
		a, _ := Parse(b)
		m, _ := Parse(merged)
		if Canonical(a) != Canonical(m) {
			t.Errorf("%s: Merge(Split(doc)) differs from doc:\n%s", ex, merged)
		}
	}
}

// TestMerge_RCFG63_HATimingRules: dmzd.yml's ha_timing goes into node.yml's ha; a value in both files takes dmzd.yml's with a warning; an unknown key, a
// takeback key that is not timing, and ha_timing without an ha are refused.
func TestMerge_RCFG63_HATimingRules(t *testing.T) {
	node := "schema_version: 2\nha:\n  role: primary\n  takeback: {mode: delay, delay: 300}\n"
	for _, tc := range []struct {
		name, node, shared string
		wantIn, wantErr    string
		wantWarn           bool
	}{
		{"node.yml copy only: read as it is", node, "schema_version: 2\n", "delay: 300", "", false},
		{"dmzd.yml only", "schema_version: 2\nha:\n  role: primary\n", "schema_version: 2\nha_timing:\n  takeback: {delay: 120, period: 3600}\n  damping: {pivot_min_interval: 10}\n", "pivot_min_interval: 10", "", false},
		{"both: dmzd.yml wins, with a warning", node, "schema_version: 2\nha_timing:\n  takeback: {delay: 120}\n", "delay: 120", "", true},
		{"takeback keeps its mode", node, "schema_version: 2\nha_timing:\n  takeback: {period: 60}\n", "mode: delay", "", false},
		{"an unknown key", node, "schema_version: 2\nha_timing:\n  advert: 1\n", "", "ha_timing.advert: only damping and takeback", false},
		{"a takeback key that is not timing", node, "schema_version: 2\nha_timing:\n  takeback: {mode: manual}\n", "", "ha_timing.takeback.mode: only delay and period", false},
		{"ha_timing twice", node, "schema_version: 2\nha_timing:\n  damping: {}\nha_timing:\n  takeback: {delay: 1}\n", "", "dmzd.yml has the key ha_timing twice", false},
		{"no ha in node.yml", "schema_version: 2\n", "schema_version: 2\nha_timing:\n  damping: {}\n", "", "node.yml has no ha section", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, warns, err := MergeWarn([]byte(tc.node), []byte(tc.shared))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), tc.wantIn) || strings.Contains(string(out), HATimingKey) {
				t.Errorf("merged:\n%s", out)
			}
			if (len(warns) > 0) != tc.wantWarn {
				t.Errorf("warnings %v, want %v", warns, tc.wantWarn)
			}
			if tc.wantWarn && !strings.Contains(warns[0], "ha.takeback.delay is in both node.yml and dmzd.yml") {
				t.Errorf("warning: %q", warns[0])
			}
		})
	}
}

// TestWriteFile_RCFG63_MovesTheNodeCopyWithoutTheNodePermission: a box split before R-CFG-63 has ha.damping and ha.takeback.delay in node.yml; the next
// write without the node permission moves them to dmzd.yml's ha_timing; a change of the node's own ha keys still needs the permission.
func TestWriteFile_RCFG63_MovesTheNodeCopyWithoutTheNodePermission(t *testing.T) {
	dir := t.TempDir()
	np, mp := filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	oldNode := "schema_version: 2\nhostname: a\nha:\n  role: primary\n  takeback: {mode: delay, delay: 300}\n  damping: {pivot_min_interval: 10}\n"
	if err := os.WriteFile(np, []byte(oldNode), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, []byte("schema_version: 2\nlog_level: info\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	doc, warns, err := ReadFileWarn(mp)
	if err != nil || len(warns) != 0 {
		t.Fatalf("the node.yml copy is read: err %v warns %v", err, warns)
	}
	if err := WriteFile(mp, doc, 0o640, WriteOpts{}); err != nil {
		t.Fatalf("moving the timing values needs no node permission (R-CFG-63): %v", err)
	}
	nb, _ := os.ReadFile(np)
	mb, _ := os.ReadFile(mp)
	if strings.Contains(string(nb), "damping") || strings.Contains(string(nb), "delay: 300") || !strings.Contains(string(nb), "mode: delay") {
		t.Errorf("node.yml:\n%s", nb)
	}
	if !strings.Contains(string(mb), "ha_timing:") || !strings.Contains(string(mb), "pivot_min_interval: 10") || !strings.Contains(string(mb), "delay: 300") {
		t.Errorf("dmzd.yml:\n%s", mb)
	}
	changed := []byte(strings.Replace(string(doc), "role: primary", "role: secondary", 1))
	if err := WriteFile(mp, changed, 0o640, WriteOpts{}); err == nil {
		t.Error("a change of ha.role was written without the node permission")
	}
}
