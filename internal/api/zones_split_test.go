// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"gopkg.in/yaml.v3"
)

// splitLayout turns a service's one-file configuration into node.yml and dmzd.yml (R-CFG-58), with dhcp in dmzd.yml's zones (R-CFG-62) unless
// oldNode keeps it in node.yml, as a box split before R-CFG-62 has it.
func splitLayout(t *testing.T, s *Service, oldNode bool) (nodePath, mainPath string) {
	t.Helper()
	doc := mustRead(t, s.ConfigPath)
	node, shared, err := config.Split(doc)
	if err != nil {
		t.Fatal(err)
	}
	if oldNode {
		addr := "  address: 10.10.0.1/24\n"
		if !strings.Contains(string(node), addr) {
			t.Fatalf("node.yml lacks %q:\n%s", addr, node)
		}
		node = []byte(strings.Replace(string(node), addr, addr+"  dhcp: {enabled: true, range: 10.10.0.100 - 10.10.0.253, lease_time: 3600}\n", 1))
		shared = withoutZoneDhcp(t, shared) // the zone's other settings stay in dmzd.yml (R-CFG-67): only the dhcp is the old node.yml copy
	}
	dir := filepath.Dir(s.ConfigPath)
	nodePath, mainPath = filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
	if err := os.WriteFile(nodePath, node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainPath, shared, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.ConfigPath); err != nil {
		t.Fatal(err)
	}
	s.ConfigPath = mainPath
	return nodePath, mainPath
}

// withoutZoneDhcp is dmzd.yml without the dhcp of each zone (and without zones when nothing else is left in it).
func withoutZoneDhcp(t *testing.T, shared []byte) []byte {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(shared, &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != config.ZonesKey {
			continue
		}
		zones := root.Content[i+1]
		var keep []*yaml.Node
		for j := 0; j+1 < len(zones.Content); j += 2 {
			z := zones.Content[j+1]
			var c []*yaml.Node
			for x := 0; x+1 < len(z.Content); x += 2 {
				if z.Content[x].Value != "dhcp" {
					c = append(c, z.Content[x], z.Content[x+1])
				}
			}
			z.Content = c
			if len(c) > 0 {
				keep = append(keep, zones.Content[j], z)
			}
		}
		zones.Content = keep
		if len(keep) == 0 {
			root.Content = append(root.Content[:i], root.Content[i+2:]...)
		}
		break
	}
	b, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// R-CFG-62, Q-HA-11: in the split layout a zone's dhcp lives in dmzd.yml's zones; a push carries a changed reservation to the peer, where it lands in
// the peer's dmzd.yml, also when the peer still had its dhcp in node.yml (the push moves it).
func TestPush_RCFG62_ZoneDhcpTravelsBetweenSplitNodes(t *testing.T) {
	for _, peerOld := range []bool{false, true} {
		name := map[bool]string{false: "peer split with zones", true: "peer still has dhcp in node.yml"}[peerOld]
		t.Run(name, func(t *testing.T) {
			a, b, _ := twoNodes(t)
			if !strings.Contains(string(mustRead(t, a.ConfigPath)), "dhcp:") {
				t.Fatal("the fixture needs a zone with dhcp")
			}
			_, aMain := splitLayout(t, a, false)
			bNode, bMain := splitLayout(t, b, peerOld)
			if !strings.Contains(string(mustRead(t, aMain)), "zones:") {
				t.Fatalf("node A's dmzd.yml carries the zone's dhcp:\n%s", mustRead(t, aMain))
			}
			if peerOld && !strings.Contains(string(mustRead(t, bNode)), "dhcp:") {
				t.Fatalf("node B starts with dhcp in node.yml:\n%s", mustRead(t, bNode))
			}
			ctx := context.Background()
			doc := string(mustRead(t, aMain))
			i := strings.Index(doc, "range: ")
			if i < 0 {
				t.Fatalf("no dhcp range in A's dmzd.yml:\n%s", doc)
			}
			j := i + strings.Index(doc[i:], "\n")
			edit(t, aMain, doc[i:j], "range: 10.10.0.150 - 10.10.0.200")

			st, err := a.SyncStatus(ctx)
			if err != nil || st.InSync || len(st.ZoneDiff) != 1 || st.ZoneDiff[0].Key != "dhcp" {
				t.Fatalf("status should show one dhcp difference: %+v %v", st, err)
			}
			if _, err := a.Push(ctx, 1); err != nil {
				t.Fatal(err)
			}
			bn, bm := string(mustRead(t, bNode)), string(mustRead(t, bMain))
			if strings.Contains(bn, "dhcp:") {
				t.Errorf("node B's node.yml holds no dhcp after the push:\n%s", bn)
			}
			if !strings.Contains(bm, "zones:") || !strings.Contains(bm, "10.10.0.150 - 10.10.0.200") {
				t.Errorf("node B's dmzd.yml has the new range under zones:\n%s", bm)
			}
			if st, err := a.SyncStatus(ctx); err != nil || len(st.ZoneDiff) != 0 {
				t.Errorf("after the push the zones are equal: %+v %v", st, err)
			}
		})
	}
}
