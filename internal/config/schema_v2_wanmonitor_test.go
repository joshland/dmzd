// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RALERT14_WanMonitor: schema_v2.json accepts `wan.monitor` with its four keys and refuses an unknown key, an empty or repeated target list and a
// non-boolean `enabled` (R-ALERT-14, Q-NET-8). The reference schema, the owner's, is not touched.
func TestSchemaV2_RALERT14_WanMonitor(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	for _, tc := range []struct {
		name, doc string
		ok        bool
	}{
		{"enabled", "wan: {monitor: {enabled: true}}\n", true},
		{"all keys", "wan: {monitor: {enabled: true, targets: [gateway, public], interval: 5s, down_after: 60s}}\n", true},
		{"unknown key", "wan: {monitor: {mode: x}}\n", false},
		{"empty targets", "wan: {monitor: {targets: []}}\n", false},
		{"repeated target", "wan: {monitor: {targets: [public, public]}}\n", false},
		{"enabled not a bool", "wan: {monitor: {enabled: 1}}\n", false},
		{"interval not a string", "wan: {monitor: {interval: 5}}\n", false},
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
