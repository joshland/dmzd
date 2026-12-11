// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-HA-57: `sync: {block, reason}` takes `all` alone or categories (a dmzd.yml section, tokens, keys, zones); never sync itself or a node.yml
// section; a reason is required with a block; schema 2 only.
func TestSyncBlock_RHA57_Validation(t *testing.T) {
	base, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, add, want string
	}{
		{"categories", "schema_version: 2\nsync: {block: [routing, tokens, zones], reason: BGP migration}\n", ""},
		{"all", "schema_version: 2\nsync: {block: [all], reason: upgrade}\n", ""},
		{"empty block, no reason", "schema_version: 2\nsync: {block: []}\n", ""},
		{"schema 1", "sync: {block: [routing], reason: x}\n", "sync: needs schema_version: 2"},
		{"no reason", "schema_version: 2\nsync: {block: [routing]}\n", "sync.reason: is required with a block"},
		{"itself", "schema_version: 2\nsync: {block: [sync], reason: x}\n", "sync.block[0]: sync is never copied"},
		{"node section", "schema_version: 2\nsync: {block: [lan], reason: x}\n", "sync.block[0]: lan is in node.yml"},
		{"unknown", "schema_version: 2\nsync: {block: [bgp], reason: x}\n", `sync.block[0]: unknown category "bgp"`},
		{"twice", "schema_version: 2\nsync: {block: [dns, dns], reason: x}\n", "sync.block[1]: listed twice"},
		{"all with others", "schema_version: 2\nsync: {block: [all, dns], reason: x}\n", "sync.block: all blocks every category"},
		{"unknown key", "schema_version: 2\nsync: {block: [dns], reason: x, until: 2027-01-01}\n", "sync.until: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse(append(append([]byte{}, base...), tc.add...))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if tc.want == "" && errs != "" {
				t.Fatalf("want valid, got:\n%s", errs)
			}
			if tc.want != "" && !strings.Contains(errs, tc.want) {
				t.Fatalf("want %q, got:\n%s", tc.want, errs)
			}
		})
	}
	cats := SyncCategories()
	for _, c := range []string{"routing", "firewall", "tokens", "keys", "zones"} {
		if !inKeys(cats, c) {
			t.Errorf("category %s missing: %v", c, cats)
		}
	}
	for _, c := range append([]string{SyncKey, "schema_version"}, config.NodeKeys...) {
		if inKeys(cats, c) {
			t.Errorf("%s must not be a category: %v", c, cats)
		}
	}
}
