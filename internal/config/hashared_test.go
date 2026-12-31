// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSplit_RCFG66_SharedHAGoesToHAShared: the split of every HA example puts ha.vip, vrid, auth_pass_file, sync_key_file and sync_port under dmzd.yml's
// ha_shared, leaves the node's own side (role, interface, peer) in node.yml's ha, and the merge gives the original document back.
func TestSplit_RCFG66_SharedHAGoesToHAShared(t *testing.T) {
	exs, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	n := 0
	for _, path := range exs {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		ha, ok := doc.(*Map).Get("ha")
		if !ok {
			continue
		}
		hm, _ := ha.(*Map)
		if _, ok := hm.Get("vip"); !ok {
			continue
		}
		n++
		node, shared, err := Split(b)
		if err != nil {
			t.Fatal(err)
		}
		nd, _ := Parse(node)
		sd, _ := Parse(shared)
		nha, _ := nd.(*Map).Get("ha")
		for _, k := range HASharedKeys {
			if _, ok := nha.(*Map).Get(k); ok {
				t.Errorf("%s: node.yml keeps ha.%s", path, k)
			}
		}
		for _, k := range []string{"role", "interface", "peer"} {
			if _, inDoc := hm.Get(k); inDoc {
				if _, ok := nha.(*Map).Get(k); !ok {
					t.Errorf("%s: node.yml lost ha.%s", path, k)
				}
			}
		}
		hs, ok := sd.(*Map).Get(HASharedKey)
		if !ok {
			t.Fatalf("%s: dmzd.yml has no %s:\n%s", path, HASharedKey, shared)
		}
		if _, ok := hs.(*Map).Get("vip"); !ok {
			t.Errorf("%s: %s has no vip", path, HASharedKey)
		}
		merged, warns, err := MergeWarn(node, shared)
		if err != nil || len(warns) != 0 {
			t.Fatalf("%s: merge: %v %v", path, err, warns)
		}
		m, _ := Parse(merged)
		if Canonical(doc) != Canonical(m) {
			t.Errorf("%s: Merge(Split(doc)) differs from doc:\n%s", path, merged)
		}
	}
	if n < 5 {
		t.Fatalf("only %d HA examples with ha.vip", n)
	}
}

// TestMerge_RCFG66_HASharedRules: dmzd.yml's ha_shared goes into node.yml's ha; a node.yml copy alone is read as it is; a key in both files takes
// dmzd.yml's with a warning; an unknown key, ha_shared twice, ha_shared in node.yml, and ha_shared without an ha are refused.
func TestMerge_RCFG66_HASharedRules(t *testing.T) {
	own := "schema_version: 2\nha:\n  enabled: true\n  role: primary\n  interface: {link: ha0, address: 192.168.255.1/30}\n  peer: 192.168.255.2\n"
	legacy := own + "  vip: {lan: 10.0.0.1/24}\n"
	for _, tc := range []struct {
		name, node, shared string
		wantIn, wantErr    string
		wantWarn           bool
	}{
		{"node.yml copy only: read as it is", legacy, "schema_version: 2\n", "lan: 10.0.0.1/24", "", false},
		{"dmzd.yml only", own, "schema_version: 2\nha_shared:\n  vip: {lan: 10.0.0.1/24, wan: 203.0.113.5/29}\n  vrid: 51\n", "wan: 203.0.113.5/29", "", false},
		{"both: dmzd.yml wins, with a warning", legacy, "schema_version: 2\nha_shared:\n  vip: {lan: 10.0.0.9/24}\n", "lan: 10.0.0.9/24", "", true},
		{"the node's own side is kept", own, "schema_version: 2\nha_shared:\n  vrid: 7\n", "peer: 192.168.255.2", "", false},
		{"an own key in ha_shared", own, "schema_version: 2\nha_shared:\n  peer: 192.168.255.9\n", "", "ha_shared.peer: only vip, vrid", false},
		{"ha_shared twice", own, "schema_version: 2\nha_shared:\n  vrid: 1\nha_shared:\n  vrid: 2\n", "", "dmzd.yml has the key ha_shared twice", false},
		{"ha_shared in node.yml", own + "ha_shared:\n  vrid: 1\n", "schema_version: 2\n", "", "node.yml has the key ha_shared: it belongs in dmzd.yml", false},
		{"no ha in node.yml", "schema_version: 2\n", "schema_version: 2\nha_shared:\n  vrid: 1\n", "", "node.yml has no ha section: this node's own side comes first, `dmzctl links role", false},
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
			if !strings.Contains(string(out), tc.wantIn) || strings.Contains(string(out), HASharedKey) {
				t.Errorf("merged:\n%s", out)
			}
			if (len(warns) > 0) != tc.wantWarn {
				t.Errorf("warnings %v, want %v", warns, tc.wantWarn)
			}
			if tc.wantWarn && !strings.Contains(warns[0], "ha.vip is in both node.yml and dmzd.yml (ha_shared)") {
				t.Errorf("warning: %q", warns[0])
			}
		})
	}
}

// TestWriteFile_RCFG66_MovesTheNodeCopyWithoutTheNodePermission: a box split before R-CFG-66 has ha.vip and the secrets in node.yml; the next write
// without the node permission moves them to dmzd.yml's ha_shared; a change of the node's own ha keys still needs the permission.
func TestWriteFile_RCFG66_MovesTheNodeCopyWithoutTheNodePermission(t *testing.T) {
	dir := t.TempDir()
	np, mp := filepath.Join(dir, NodeFile), filepath.Join(dir, MainFile)
	oldNode := "schema_version: 2\nhostname: a\nha:\n  enabled: true\n  role: primary\n  peer: 192.168.255.2\n  vip: {lan: 10.0.0.1/24}\n" +
		"  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n"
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
		t.Fatalf("moving the shared part needs no node permission (R-CFG-66): %v", err)
	}
	nb, _ := os.ReadFile(np)
	mb, _ := os.ReadFile(mp)
	if strings.Contains(string(nb), "vip") || strings.Contains(string(nb), "secret") || !strings.Contains(string(nb), "peer: 192.168.255.2") {
		t.Errorf("node.yml:\n%s", nb)
	}
	if !strings.Contains(string(mb), "ha_shared:") || !strings.Contains(string(mb), "lan: 10.0.0.1/24") || !strings.Contains(string(mb), "sync_key_file") {
		t.Errorf("dmzd.yml:\n%s", mb)
	}
	changed := []byte(strings.Replace(string(doc), "role: primary", "role: secondary", 1))
	if err := WriteFile(mp, changed, 0o640, WriteOpts{}); err == nil {
		t.Error("a change of ha.role was written without the node permission")
	}
}

// TestMerge_RCFG68_TwoSchemasFromTwoOnAreReadAtTheLower: node.yml and dmzd.yml at 2 and 3 (a migration not run yet, a dmzd.yml copied from a node
// at the other number) merge at the lower number with a warning naming `dmzctl migrate upgrade`; 1 against 2 is still refused.
func TestMerge_RCFG68_TwoSchemasFromTwoOnAreReadAtTheLower(t *testing.T) {
	for _, tc := range []struct {
		node, main, want, err string
	}{
		{"schema_version: 3\nhostname: a\n", "schema_version: 2\nfirewall: {lan_to_wan: allow}\n", "schema_version: 2", ""},
		{"schema_version: 2\nhostname: a\n", "schema_version: 3\nfirewall: {lan_to_wan: allow}\n", "schema_version: 2", ""},
		{"schema_version: 1\nhostname: a\n", "schema_version: 2\nfirewall: {lan_to_wan: allow}\n", "", "both files carry the same one"},
	} {
		out, warns, err := MergeWarn([]byte(tc.node), []byte(tc.main))
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q + %q: err %v, want %q", tc.node, tc.main, err, tc.err)
			}
			continue
		}
		if err != nil || !strings.Contains(string(out), tc.want) || len(warns) != 1 || !strings.Contains(warns[0], "dmzctl migrate upgrade") {
			t.Errorf("%q + %q: %v %v\n%s", tc.node, tc.main, err, warns, out)
		}
	}
}
