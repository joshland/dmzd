// SPDX-License-Identifier: GPL-2.0-only

package testutil

import (
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestAdditionsReachNewBranches checks that the generator yields valid configs that carry the list entries the examples lack.
func TestAdditionsReachNewBranches(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	valid := map[string]int{}
	total := 0
	for _, f := range append(files, rig...) {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range Additions(root, "x") {
			total++
			if _, err := model.Resolve(c.Doc); err == nil {
				// the name is x/add/<kind>/<offset>; count by kind
				k := c.Name[len("x/add/"):]
				for i := 0; i < len(k); i++ {
					if k[i] == '/' {
						k = k[:i]
						break
					}
				}
				valid[k]++
			}
		}
	}
	t.Logf("%d additions, valid by kind: %v", total, valid)
	for _, kind := range []string{"forward-tcp", "forward-udp-remap", "snat", "zone-allow", "pinhole-tcp", "pinhole-icmp", "lan-secondary",
		"wan-secondary", "reservation", "dns-host", "dns-zone-block", "dns-zone-forward", "vpn-peer", "vpn-peer-policy", "vpn-tunnel-policy-allow"} {
		if valid[kind] == 0 {
			t.Errorf("no valid config of kind %s: the generator never reaches that branch", kind)
		}
	}
}
