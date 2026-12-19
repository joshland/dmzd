// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RMWAN1_Uplinks: schema_v2.json accepts `uplinks` and the WAN's tier and check, and refuses an unknown key, a tier out of range and an
// empty list (R-MWAN-1, R-MWAN-2).
func TestSchemaV2_RMWAN1_Uplinks(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"static and dhcp", "uplinks: [{name: wan1, match: {mac: 'aa:bb:cc:dd:ee:03'}, address: 198.51.100.2/30, gateway: 198.51.100.1}, {link: wan2, address: dhcp, tier: 3, check: {targets: [public], interval: 1s}}]\n", true},
		{"wan tier and check", "wan: {tier: 2, check: {up_after: 1m}}\n", true},
		{"unknown key", "uplinks: [{address: dhcp, weight: 2}]\n", false},
		{"tier 10", "uplinks: [{address: dhcp, tier: 10}]\n", false},
		{"empty", "uplinks: []\n", false},
		{"check unknown key", "uplinks: [{address: dhcp, check: {fall: 3}}]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, err := toJSON(mustParse(t, tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Validate(j) == nil; got != tc.ok {
				t.Errorf("valid = %v, want %v", got, tc.ok)
			}
		})
	}
}
