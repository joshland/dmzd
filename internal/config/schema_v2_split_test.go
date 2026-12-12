// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RSPLIT1_Slices: schema_v2.json accepts ha.mode split with ha.slices and refuses an unknown mode, a slice without an owner or a LAN VIP, an owner that is not a
// node, an unknown slice key and a bad slice name. The cross-field rules (VIPs inside their zone, no VIP twice) are the validator's (TestSplit_RSPLIT2_Validation).
func TestSchemaV2_RSPLIT1_Slices(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	two := "[{name: a, owner: primary, lan: {lan0: 10.0.0.2/24}}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]"
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"split with two slices", "ha: {mode: split, slices: " + two + "}\n", true},
		{"active-standby", "ha: {mode: active-standby}\n", true},
		{"unknown mode", "ha: {mode: triple}\n", false},
		{"full slice", "ha: {mode: split, slices: [{name: a, owner: primary, lan: {lan0: 10.0.0.2/24}, wan: 1.1.1.3/29, ranges: {lan0: \"10.0.0.100 - 10.0.0.149\"}, reservations: [10.0.0.20]}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", true},
		{"one slice", "ha: {mode: split, slices: [{name: a, owner: primary, lan: {lan0: 10.0.0.2/24}}]}\n", false},
		{"no owner", "ha: {mode: split, slices: [{name: a, lan: {lan0: 10.0.0.2/24}}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", false},
		{"owner a third node", "ha: {mode: split, slices: [{name: a, owner: tertiary, lan: {lan0: 10.0.0.2/24}}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", false},
		{"no lan", "ha: {mode: split, slices: [{name: a, owner: primary}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", false},
		{"unknown slice key", "ha: {mode: split, slices: [{name: a, owner: primary, lan: {lan0: 10.0.0.2/24}, colour: red}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", false},
		{"R-SPLIT-12 network on the WAN and a zone", "wan: {network: 203.0.113.0/29}\nlan: {network: 10.0.0.0/24}\n", true},
		{"R-SPLIT-12 network not a prefix", "lan: {network: lan-a}\n", false},
		{"bad name", "ha: {mode: split, slices: [{name: A_1, owner: primary, lan: {lan0: 10.0.0.2/24}}, {name: b, owner: secondary, lan: {lan0: 10.0.0.3/24}}]}\n", false},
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
