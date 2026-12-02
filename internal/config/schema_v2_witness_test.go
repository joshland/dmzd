// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RSW29_WitnessLease: schema_v2.json accepts `ha.witness_lease: {address, port}` and refuses an unknown key, a missing address and a port outside
// 1024-65535. The reference schema, the owner's, is not touched.
func TestSchemaV2_RSW29_WitnessLease(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"address", "ha: {witness_lease: {address: 10.0.0.9}}\n", true},
		{"address and port", "ha: {witness_lease: {address: 10.0.0.9, port: 7950}}\n", true},
		{"no address", "ha: {witness_lease: {port: 7950}}\n", false},
		{"unknown key", "ha: {witness_lease: {address: 10.0.0.9, bogus: x}}\n", false},
		{"key file", "ha: {witness_lease: {address: 10.0.0.9, key_file: /etc/dmz/ha/witness.key}}\n", true},
		{"key file not a string", "ha: {witness_lease: {address: 10.0.0.9, key_file: 5}}\n", false},
		{"port low", "ha: {witness_lease: {address: 10.0.0.9, port: 80}}\n", false},
		{"port a string", "ha: {witness_lease: {address: 10.0.0.9, port: x}}\n", false},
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
