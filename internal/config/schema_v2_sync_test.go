// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RHA57_Sync: schema_v2.json accepts `sync: {block: [...], reason}` and refuses an unknown key or a repeated category (R-HA-57).
func TestSchemaV2_RHA57_Sync(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"block", "sync: {block: [routing, tokens], reason: migration}\n", true},
		{"unknown key", "sync: {block: [routing], until: soon}\n", false},
		{"twice", "sync: {block: [dns, dns], reason: x}\n", false},
		{"not a list", "sync: {block: routing, reason: x}\n", false},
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
