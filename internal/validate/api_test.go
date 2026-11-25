// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestCheckAPI_RAPI14: `api.listen` (Q-API-3) is schema 2 only, ADDRESS:PORT, an IP literal, and one of a LAN's own static addresses (address,
// secondary, IPv6 address): never a wildcard, a name, the WAN, a VIP or an address no LAN has (R-API-3, R-API-8).
func TestCheckAPI_RAPI14(t *testing.T) {
	v2 := "schema_version: 2\nwan: {name: wan0, address: 203.0.113.2/29}\n" +
		"lan: {name: lan0, address: 10.20.0.2/24, secondary: [10.21.0.1/24], ipv6: {prefix: '2001:db8:1::/64', address: '2001:db8:1::2/64'}}\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"absent", v2, ""},
		{"section without the key", v2 + "api: {}\n", ""},
		{"the LAN address", v2 + "api: {listen: '10.20.0.2:8443'}\n", ""},
		{"another port", v2 + "api: {listen: '10.20.0.2:9443'}\n", ""},
		{"a LAN secondary", v2 + "api: {listen: '10.21.0.1:8443'}\n", ""},
		{"the LAN IPv6 address", v2 + "api: {listen: '[2001:db8:1::2]:8443'}\n", ""},
		{"needs schema 2", "lan: {name: lan0, address: 10.20.0.2/24}\napi: {listen: '10.20.0.2:8443'}\n", "api: needs schema_version: 2"},
		{"not a mapping", v2 + "api: yes\n", "api: must be a mapping"},
		{"unknown key", v2 + "api: {listen: '10.20.0.2:8443', port: 1}\n", "api.port: unknown key"},
		{"no port", v2 + "api: {listen: 10.20.0.2}\n", "must be ADDRESS:PORT"},
		{"a name", v2 + "api: {listen: 'fw.lan:8443'}\n", "must be an IP address, not a name"},
		{"port out of range", v2 + "api: {listen: '10.20.0.2:70000'}\n", "the port must be 1 to 65535"},
		{"wildcard", v2 + "api: {listen: '0.0.0.0:8443'}\n", "a wildcard address would answer on the WAN"},
		{"wildcard v6", v2 + "api: {listen: '[::]:8443'}\n", "a wildcard address would answer on the WAN"},
		{"the WAN address", v2 + "api: {listen: '203.0.113.2:8443'}\n", "203.0.113.2 is not an address of a LAN in this document"},
		{"an address no LAN has", v2 + "api: {listen: '10.20.0.9:8443'}\n", "is not an address of a LAN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkAPI(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
