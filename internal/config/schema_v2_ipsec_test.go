// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestSchemaV2_RIPSEC3_Section: schema_v2.json accepts the top-level `ipsec` section with its tunnel keys and refuses an unknown key, a missing required key and an
// auth with an unknown key (R-IPSEC-3, Q-VPN-3). The reference schema, the owner's, is not touched.
func TestSchemaV2_RIPSEC3_Section(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatalf("compile schema_v2.json: %v", err)
	}
	ok := "{name: a, peer: 192.0.2.1, auth: {psk_file: /p}, local_networks: [10.1.0.0/24], peer_networks: [10.2.0.0/24]"
	for _, tc := range []struct {
		name, doc string
		valid     bool
	}{
		{"minimal", "ipsec: {tunnels: [" + ok + "}]}\n", true},
		{"all keys", "ipsec: {tunnels: [" + ok + ", local: vip, local_id: a, remote_id: b, ike: x, esp: [y], namespace: sites, inbound: {default: deny}}]}\n", true},
		{"unknown section key", "ipsec: {peers: []}\n", false},
		{"unknown tunnel key", "ipsec: {tunnels: [" + ok + ", mtu: 1}]}\n", false},
		{"missing peer", "ipsec: {tunnels: [{name: a, auth: {psk_file: /p}, local_networks: [x], peer_networks: [y]}]}\n", false},
		{"empty networks", "ipsec: {tunnels: [{name: a, peer: p, auth: {psk_file: /p}, local_networks: [], peer_networks: [y]}]}\n", false},
		{"local not an enum value", "ipsec: {tunnels: [" + ok + ", local: lan}]}\n", false},
		{"auth unknown key", "ipsec: {tunnels: [{name: a, peer: p, auth: {secret: x}, local_networks: [x], peer_networks: [y]}]}\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, err := toJSON(mustParse(t, tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Validate(j) == nil; got != tc.valid {
				t.Errorf("valid = %v, want %v", got, tc.valid)
			}
		})
	}
}

// TestSchemaV2_RFW42_HoldStrict: schema_v2.json accepts firewall.hold_strict as a boolean and refuses another type (R-FW-42, Q-FW-18).
func TestSchemaV2_RFW42_HoldStrict(t *testing.T) {
	s, err := jsonschema.NewCompiler().Compile("schema_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		doc   string
		valid bool
	}{{"firewall: {hold_strict: true}\n", true}, {"firewall: {hold_strict: false}\n", true}, {"firewall: {hold_strict: 1}\n", false}} {
		j, err := toJSON(mustParse(t, tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Validate(j) == nil; got != tc.valid {
			t.Errorf("%q: valid = %v, want %v", tc.doc, got, tc.valid)
		}
	}
}
