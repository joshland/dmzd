// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CFG-58 (Q-CFG-17): links is a node key. The node of the report: the WAN, the LAN and the HA link are VLANs on one trunk.
const linksNode = `schema_version: 2
hostname: fw0
wan:
  link: wan0
  mode: gateway
  address: 203.0.113.2/29
lan:
  link: lan0
  address: 10.20.0.2/24
`

const linksList = `links:
- {name: trunk0, kind: ethernet, match: {name: ens16}}
- {name: wan0, kind: vlan, parent: trunk0, id: 421}
- {name: lan0, kind: vlan, parent: trunk0, id: 427}
`

const linksShared = `schema_version: 2
firewall:
  lan_to_wan: allow
`

func TestSplit_RCFG58_QCFG17_LinksGoToNodeYml(t *testing.T) {
	node, shared, err := Split([]byte(linksNode + linksList + "firewall:\n  lan_to_wan: allow\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(node), "links:") || !strings.Contains(string(node), "id: 421") {
		t.Errorf("node.yml has the links:\n%s", node)
	}
	if strings.Contains(string(shared), "links") {
		t.Errorf("dmzd.yml has no links:\n%s", shared)
	}
}

func TestMerge_RCFG58_QCFG17_LegacyLinksInDmzdYml(t *testing.T) {
	t.Run("read with a warning while node.yml has none", func(t *testing.T) {
		merged, warns, err := MergeWarn([]byte(linksNode), []byte(linksShared+linksList))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(merged), "id: 427") {
			t.Errorf("the merged document has the links:\n%s", merged)
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "links") || !strings.Contains(warns[0], NodeFile) {
			t.Errorf("one warning that names links and node.yml: %q", warns)
		}
	})
	t.Run("in both files is refused", func(t *testing.T) {
		_, _, err := MergeWarn([]byte(linksNode+linksList), []byte(linksShared+linksList))
		if err == nil || !strings.Contains(err.Error(), "links") || !strings.Contains(err.Error(), "both") {
			t.Errorf("links in both files: %v", err)
		}
	})
	t.Run("in node.yml has no warning", func(t *testing.T) {
		_, warns, err := MergeWarn([]byte(linksNode+linksList), []byte(linksShared))
		if err != nil || len(warns) != 0 {
			t.Errorf("err %v warns %q", err, warns)
		}
	})
}

// The next write of any kind moves a legacy links to node.yml, without the node permission: nothing in it changes (Q-CFG-17).
func TestWriteFile_RCFG60_QCFG17_TheNextWriteMovesLegacyLinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, MainFile)
	np := filepath.Join(dir, NodeFile)
	if err := os.WriteFile(np, []byte(linksNode), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(linksShared+linksList), 0o640); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(b), "lan_to_wan: allow", "lan_to_wan: deny", 1)
	if err := WriteFile(path, []byte(edited), 0o640, WriteOpts{}); err != nil {
		t.Fatalf("a shared change on a box with legacy links needs no node permission: %v", err)
	}
	n, _ := os.ReadFile(np)
	s, _ := os.ReadFile(path)
	if !strings.Contains(string(n), "links:") || !strings.Contains(string(n), "id: 421") {
		t.Errorf("node.yml has the links now:\n%s", n)
	}
	if strings.Contains(string(s), "links") || !strings.Contains(string(s), "lan_to_wan: deny") {
		t.Errorf("dmzd.yml has the change and no links:\n%s", s)
	}
	after, warns, err := ReadFileWarn(path)
	if err != nil || len(warns) != 0 {
		t.Fatalf("err %v warns %q", err, warns)
	}
	a, _ := Parse(after)
	e, _ := Parse([]byte(edited))
	if Canonical(a) != Canonical(e) {
		t.Errorf("the document is the one written:\n%s", after)
	}
	// a real change of the links still needs the permission
	changed := strings.Replace(string(after), "id: 427", "id: 428", 1)
	if err := WriteFile(path, []byte(changed), 0o640, WriteOpts{}); err == nil {
		t.Error("a change of links without NodeWritable must be refused")
	}
}

func TestWriteFile_RCFG60_QCFG17_AChangedLegacyLinksNeedsThePermission(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, MainFile)
	if err := os.WriteFile(filepath.Join(dir, NodeFile), []byte(linksNode), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(linksShared+linksList), 0o640); err != nil {
		t.Fatal(err)
	}
	b, _ := ReadFile(path)
	changed := strings.Replace(string(b), "id: 427", "id: 428", 1)
	if err := WriteFile(path, []byte(changed), 0o640, WriteOpts{}); err == nil {
		t.Error("moving the links and changing them is a node change: refused without NodeWritable")
	}
	if s, _ := os.ReadFile(path); !strings.Contains(string(s), "id: 427") {
		t.Errorf("a refused write writes nothing:\n%s", s)
	}
}
