// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func TestCheckAdmin(t *testing.T) {
	const key = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE="
	base := "schema_version: 2\nadmin:\n  enabled: true\n  prefix: fd5a:1c2d:3e4f::/64\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"valid, no peer", base, ""},
		{"valid with a peer", base + "  peer:\n    public_key: " + key + "\n    endpoints: {lan: 10.0.0.2}\n", ""},
		{"disabled needs nothing", "schema_version: 2\nadmin: {enabled: false}\n", ""},
		{"needs schema 2", "admin: {enabled: true, prefix: 'fd5a:1c2d:3e4f::/64'}\n", "admin: needs schema_version: 2"},
		{"bad schema version", "schema_version: 3\n", "schema_version: must be 1 or 2"},
		{"prefix missing", "schema_version: 2\nadmin: {enabled: true}\n", "admin.prefix: is required"},
		{"prefix not ula", "schema_version: 2\nadmin: {enabled: true, prefix: '2001:db8::/64'}\n", "admin.prefix: must be an IPv6 /64"},
		{"prefix wrong length", "schema_version: 2\nadmin: {enabled: true, prefix: 'fd5a:1c2d:3e4f::/48'}\n", "admin.prefix: must be an IPv6 /64"},
		{"port out of range", base + "  port: 65535\n", "admin.port"},
		{"ha path without ha", base + "  paths: [lan, ha]\n", "the ha path needs ha.enabled"},
		{"unknown path", base + "  paths: [wan]\n", "must be lan or ha"},
		{"duplicate path", base + "  paths: [lan, lan]\n", "duplicate path lan"},
		{"unknown key", base + "  colour: red\n", "admin.colour: unknown key"},
		{"bad peer key", base + "  peer:\n    public_key: nope\n    endpoints: {lan: 10.0.0.2}\n", "admin.peer.public_key"},
		{"endpoint missing", base + "  peer:\n    public_key: " + key + "\n    endpoints: {}\n", "admin.peer.endpoints.lan: must be an IPv4 address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			errs := checkAdmin(doc.(dict))
			got := strings.Join(errs, "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
