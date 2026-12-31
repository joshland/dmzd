// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const oneFile = `schema_version: 2
hostname: fw-a            # this node
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  address: 203.0.113.2/29
lan:
  match: {mac: "aa:bb:cc:dd:ee:02"}
  address: 10.20.0.2/24
ha:
  role: primary
# the policy
firewall:
  lan_to_wan: allow
dns:
  enabled: true
`

func TestSplit_RCFG58_EachKeyGoesToItsFileWithItsComments(t *testing.T) {
	node, shared, err := Split([]byte(oneFile))
	if err != nil {
		t.Fatal(err)
	}
	n, s := string(node), string(shared)
	for _, w := range []string{"schema_version: 2", "hostname: fw-a", "# this node", "wan:", "lan:", "ha:"} {
		if !strings.Contains(n, w) {
			t.Errorf("node.yml lacks %q:\n%s", w, n)
		}
	}
	for _, w := range []string{"schema_version: 2", "# the policy", "firewall:", "dns:"} {
		if !strings.Contains(s, w) {
			t.Errorf("dmzd.yml lacks %q:\n%s", w, s)
		}
	}
	for _, w := range []string{"firewall:", "dns:"} {
		if strings.Contains("\n"+n, "\n"+w) {
			t.Errorf("node.yml must not hold %q:\n%s", w, n)
		}
	}
	for _, w := range []string{"hostname:", "wan:", "lan:", "ha:"} {
		if strings.Contains("\n"+s, "\n"+w) {
			t.Errorf("dmzd.yml must not hold %q:\n%s", w, s)
		}
	}
}

func TestMerge_RCFG59_RefusesTheWrongFileAndDuplicates(t *testing.T) {
	for _, tc := range []struct{ name, node, shared, want string }{
		{"a shared key in node.yml", "schema_version: 2\nfirewall: {}\n", "schema_version: 2\n", "node.yml has the key firewall"},
		{"a node key in dmzd.yml", "schema_version: 2\n", "schema_version: 2\nwan: {}\n", "dmzd.yml has the key wan"},
		{"different schema versions", "schema_version: 1\n", "schema_version: 2\n", "schema_version is 1 in node.yml and 2 in dmzd.yml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Merge([]byte(tc.node), []byte(tc.shared)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRoundTrip_RCFG59_SplitThenMergeIsTheSameDocument(t *testing.T) {
	node, shared, err := Split([]byte(oneFile))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Parse([]byte(oneFile))
	b, _ := Parse(merged)
	if Canonical(a) != Canonical(b) {
		t.Errorf("the merge is not the original:\n%s", merged)
	}
}

func layout(t *testing.T) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	node, shared, _ := Split([]byte(oneFile))
	_ = os.WriteFile(filepath.Join(dir, NodeFile), node, 0o640)
	_ = os.WriteFile(filepath.Join(dir, MainFile), shared, 0o640)
	return dir, filepath.Join(dir, MainFile)
}

func TestReadFile_RCFG59_MergesWhenTheSplitLayoutIsInForce(t *testing.T) {
	dir, path := layout(t)
	b, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Parse([]byte(oneFile))
	got, _ := Parse(b)
	if Canonical(a) != Canonical(got) {
		t.Errorf("ReadFile is not the merged document:\n%s", b)
	}
	// any other path is read as one file
	one := filepath.Join(dir, "other.yml")
	_ = os.WriteFile(one, []byte("hostname: x\n"), 0o640)
	if b, _ := ReadFile(one); string(b) != "hostname: x\n" {
		t.Errorf("a path that is not dmzd.yml is read as it is: %q", b)
	}
}

func TestPath_RCFG58_IsDmzdYmlWhenNodeYmlExists(t *testing.T) {
	root := t.TempDir()
	env := func(k string) string {
		if k == "DMZ_ROOT" {
			return root
		}
		return ""
	}
	if got := Path(env); got != root+"/etc/dmz/gateway.yml" {
		t.Errorf("legacy path: %s", got)
	}
	_ = os.MkdirAll(root+"/etc/dmz", 0o755)
	_ = os.WriteFile(root+"/etc/dmz/node.yml", []byte("schema_version: 2\n"), 0o640)
	if got := Path(env); got != root+"/etc/dmz/dmzd.yml" {
		t.Errorf("split path: %s", got)
	}
	if got := Path(func(k string) string {
		if k == "DMZ_CONFIG" {
			return "/x/y.yml"
		}
		return ""
	}); got != "/x/y.yml" {
		t.Errorf("DMZ_CONFIG wins: %s", got)
	}
}

func TestWriteFile_RCFG60_NodeYmlOnlyWhenTheCallerMay(t *testing.T) {
	dir, path := layout(t)
	nodeBefore, _ := os.ReadFile(filepath.Join(dir, NodeFile))
	b, _ := ReadFile(path)
	// a change to the shared part: dmzd.yml is written, node.yml is untouched
	edited := strings.Replace(string(b), "lan_to_wan: allow", "lan_to_wan: deny", 1)
	if err := WriteFile(path, []byte(edited), 0o640, WriteOpts{}); err != nil {
		t.Fatalf("a shared change needs no node permission: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, NodeFile)); string(now) != string(nodeBefore) {
		t.Error("node.yml must not be rewritten by a shared change")
	}
	if s, _ := os.ReadFile(path); !strings.Contains(string(s), "lan_to_wan: deny") {
		t.Errorf("dmzd.yml has the change:\n%s", s)
	}
	// a change confined to the shared keys of a lan entry needs no node permission; they go to dmzd.yml's zones (R-CFG-62, R-CFG-67)
	dhcp := strings.Replace(edited, "address: 10.20.0.2/24", "address: 10.20.0.2/24\n  dhcp: {enabled: true}\n  domain: home.arpa", 1)
	if err := WriteFile(path, []byte(dhcp), 0o640, WriteOpts{}); err != nil {
		t.Fatalf("a shared zone key needs no node permission: %v", err)
	}
	if n, _ := os.ReadFile(filepath.Join(dir, NodeFile)); strings.Contains(string(n), "dhcp:") || strings.Contains(string(n), "domain:") {
		t.Errorf("node.yml keeps neither dhcp nor domain (R-CFG-62, R-CFG-67):\n%s", n)
	}
	if s, _ := os.ReadFile(path); !strings.Contains(string(s), "zones:") || !strings.Contains(string(s), "domain: home.arpa") {
		t.Errorf("dmzd.yml carries the zone's dhcp:\n%s", s)
	}
	edited = dhcp
	// a change to a node key is refused without the permission, and nothing is written
	node := strings.Replace(edited, "10.20.0.2/24", "10.20.0.9/24", 1)
	sharedBefore, _ := os.ReadFile(path)
	if err := WriteFile(path, []byte(node), 0o640, WriteOpts{}); err == nil {
		t.Fatal("a node change without NodeWritable must be refused")
	}
	if s, _ := os.ReadFile(path); string(s) != string(sharedBefore) {
		t.Error("a refused write writes nothing")
	}
	if err := WriteFile(path, []byte(node), 0o640, WriteOpts{NodeWritable: true}); err != nil {
		t.Fatal(err)
	}
	if n, _ := os.ReadFile(filepath.Join(dir, NodeFile)); !strings.Contains(string(n), "10.20.0.9/24") {
		t.Errorf("node.yml has the change:\n%s", n)
	}
}

func TestUpgrade_RCFG61_SplitsAndChecksTheMerge(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, LegacyFile), []byte(oneFile), 0o640)
	np, mp, err := Upgrade(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(np); err != nil {
		t.Error("node.yml was not written")
	}
	b, err := ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Parse([]byte(oneFile))
	got, _ := Parse(b)
	if Canonical(a) != Canonical(got) {
		t.Errorf("the upgraded files do not merge to the original:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, LegacyFile)); err != nil {
		t.Error("Upgrade leaves the legacy file to its caller (backup, then removal)")
	}
	if _, _, err := Upgrade(dir); err == nil {
		t.Error("a second upgrade must refuse: node.yml exists")
	}
}
