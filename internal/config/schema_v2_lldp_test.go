// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RLINK14_LLDP: schema_v2.json accepts `lldp: {enabled, advertise}` at the top level, on wan (advertise true is allowed, AL-LINK-1), on a lan zone and on
// ha.interface, and refuses an unknown key or a non-boolean (R-LINK-14). The reference schema, the owner's, is not touched.
func TestSchemaV2_RLINK14_LLDP(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"top", "lldp: {enabled: true, advertise: true}\n", true},
		{"wan receive", "wan: {lldp: {enabled: true}}\n", true},
		{"wan advertise false", "wan: {lldp: {advertise: false}}\n", true},
		{"wan advertise true", "wan: {lldp: {advertise: true}}\n", true},
		{"lan", "lan: {lldp: {enabled: true, advertise: true}}\n", true},
		{"ha interface", "ha: {interface: {lldp: {advertise: true}}}\n", true},
		{"unknown key", "lldp: {mode: routers-only}\n", false},
		{"not a bool", "lan: {lldp: {enabled: 1}}\n", false},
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
