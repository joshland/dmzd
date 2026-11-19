// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-VPN-32: remote_prefixes takes IPv6 networks next to IPv4 (not ::/0); a policy target may be an IPv6 CIDR; a bird peer stays IPv4 only.
func TestVPN_RVPN32_Validation(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	const old = "remote_prefixes: [192.168.60.0/24]"
	for _, tc := range []struct {
		name, from, to, want string // want "" is valid
	}{
		{"ipv6 prefix", old, "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]", ""},
		{"ipv6 only", old, "remote_prefixes: [2001:db8:60::/48]", ""},
		{"ipv6 default route", old, "remote_prefixes: [\"::/0\"]", "::/0 is not allowed"},
		{"ipv6 host bits", old, "remote_prefixes: [2001:db8:60::1/48]", "host bits"},
		{"ipv6 policy target", "{action: permit, to: lan", "{action: permit, to: 2001:db8:1::/64", ""},
		{"ipv6 policy any", "{action: permit, to: lan", "{action: permit, to: '::/0'", "::/0 is ambiguous"},
		{"bird with ipv6", old, "remote_prefixes: [192.168.60.0/24, 2001:db8:60::/48]\n            routing: bird\n            bgp_asn: 65001", "not supported with routing 'bird'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := string(b)
			if !strings.Contains(s, tc.from) {
				t.Skipf("example lacks %q", tc.from)
			}
			doc, err := config.Parse([]byte(strings.Replace(s, tc.from, tc.to, 1)))
			if err != nil {
				t.Fatal(err)
			}
			var all []string
			for _, e := range Validate(doc) {
				all = append(all, e)
			}
			got := strings.Join(all, "\n")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}
