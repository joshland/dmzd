// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// R-CFG-50. TestSchemaV2_RCFG50_WanShaping: schema_v2.json (the fragment of keys added in schema 2) accepts a valid wan.shaping and refuses a missing rate, a
// rate without a unit, an unknown overhead keyword and an extra key. The reference schema, the owner's, is not touched.
func TestSchemaV2_RCFG50_WanShaping(t *testing.T) {
	c := jsonschema.NewCompiler()
	s, err := c.Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"defaults", "wan: {shaping: {down: 450mbit, up: 40mbit}}\n", true},
		{"all keys", "wan: {shaping: {down: 1gbit, up: 38.5mbit, overhead: docsis, nat: false, ack_filter: true}}\n", true},
		{"byte overhead", "wan: {shaping: {down: 450mbit, up: 40mbit, overhead: 38}}\n", true},
		{"no up", "wan: {shaping: {down: 450mbit}}\n", false},
		{"no unit", "wan: {shaping: {down: 450, up: 40mbit}}\n", false},
		{"bad keyword", "wan: {shaping: {down: 450mbit, up: 40mbit, overhead: wifi}}\n", false},
		{"extra key", "wan: {shaping: {down: 450mbit, up: 40mbit, percent: 95}}\n", false},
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
