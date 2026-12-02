// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-SW-29: ha.witness_lease is schema 2, shared WAN, with a sync key; an address and an optional port.
func TestWitnessLease_RSW29_Validate(t *testing.T) {
	ha := "ha:\n  enabled: true\n  wan: {shared: true}\n  sync_key_file: /etc/dmz/ha/sync.key\n  witness_lease: "
	v2 := "schema_version: 2\nlan: {name: lan0}\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"address only", v2 + ha + "{address: 10.0.0.9}\n", ""},
		{"address and port", v2 + ha + "{address: 10.0.0.9, port: 7950}\n", ""},
		{"ipv6", v2 + ha + "{address: 'fd00::9'}\n", ""},
		{"schema 1", "lan: {name: lan0}\n" + ha + "{address: 10.0.0.9}\n", "needs schema_version: 2"},
		{"not a mapping", v2 + ha + "10.0.0.9\n", "must be a mapping"},
		{"no address", v2 + ha + "{port: 7950}\n", "ha.witness_lease.address: required"},
		{"bad address", v2 + ha + "{address: witness.lan}\n", "must be an IPv4 or IPv6 address"},
		{"unspecified", v2 + ha + "{address: 0.0.0.0}\n", "must be a unicast address"},
		{"loopback", v2 + ha + "{address: 127.0.0.1}\n", "must be a unicast address"},
		{"port low", v2 + ha + "{address: 10.0.0.9, port: 80}\n", "ha.witness_lease.port: must be a whole number from 1024"},
		{"port string", v2 + ha + "{address: 10.0.0.9, port: x}\n", "ha.witness_lease.port"},
		{"unknown key", v2 + ha + "{address: 10.0.0.9, bogus: x}\n", "ha.witness_lease.bogus: unknown key"},
		{"its own key file in the HA directory", v2 + ha + "{address: 10.0.0.9, key_file: /etc/dmz/ha/witness.key}\n", ""},
		{"a key file outside the HA directory", v2 + ha + "{address: 10.0.0.9, key_file: /etc/witness.key}\n", "key_file: must be a file directly in /etc/dmz/ha/"},
		{"the sync key is not the witness key", v2 + ha + "{address: 10.0.0.9, key_file: /etc/dmz/ha/sync.key}\n", "key_file"},
		{"on_unreachable block", v2 + ha + "{address: 10.0.0.9, on_unreachable: block}\n", ""},
		{"on_unreachable revert with the default wait", v2 + ha + "{address: 10.0.0.9, on_unreachable: revert}\n", ""},
		{"on_unreachable revert with revert_after", v2 + ha + "{address: 10.0.0.9, on_unreachable: revert, revert_after: 10m}\n", ""},
		{"on_unreachable something else", v2 + ha + "{address: 10.0.0.9, on_unreachable: ignore}\n", "on_unreachable: must be 'block'"},
		{"revert_after without revert", v2 + ha + "{address: 10.0.0.9, revert_after: 10m}\n", "revert_after: only with on_unreachable: revert"},
		{"revert_after with block", v2 + ha + "{address: 10.0.0.9, on_unreachable: block, revert_after: 10m}\n", "revert_after: only with"},
		{"revert_after too short", v2 + ha + "{address: 10.0.0.9, on_unreachable: revert, revert_after: 10s}\n", "revert_after: must be a duration from 1m to 24h"},
		{"revert_after too long", v2 + ha + "{address: 10.0.0.9, on_unreachable: revert, revert_after: 48h}\n", "revert_after: must be a duration"},
		{"revert_after not a duration", v2 + ha + "{address: 10.0.0.9, on_unreachable: revert, revert_after: soon}\n", "revert_after: must be a duration"},
		{"an empty key file", v2 + ha + "{address: 10.0.0.9, key_file: ''}\n", "key_file: must be the path"},
		{"no shared wan", v2 + "ha:\n  enabled: true\n  sync_key_file: /etc/dmz/ha/sync.key\n  witness_lease: {address: 10.0.0.9}\n", "needs ha.wan.shared: true"},
		{"no sync key needed: the witness has its own key", v2 + "ha:\n  enabled: true\n  wan: {shared: true}\n  witness_lease: {address: 10.0.0.9}\n", ""},
		{"ha not enabled", v2 + "ha:\n  wan: {shared: true}\n  sync_key_file: /k\n  witness_lease: {address: 10.0.0.9}\n", "needs ha.enabled: true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkHALink(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
