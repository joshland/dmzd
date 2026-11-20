// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-VAL-450: an IPv6 remote_prefixes network overlapping a LAN, WAN or tunnel IPv6 network is refused (it was silently accepted: the claim was only
// compared with IPv4 networks).
func TestVPN_RVAL450_RemotePrefixesIPv6Overlap(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-vpn-policy.yml")
	if err != nil {
		t.Fatal(err)
	}
	const old = "remote_prefixes: [192.168.60.0/24]"
	const lan = "  dns: {enabled: true}\nperformance:"
	const lanV6 = "  dns: {enabled: true}\n  ipv6: {prefix: \"2001:db8:20::/64\", ra: true, dns: auto}\nperformance:"
	for _, tc := range []struct{ name, rp, want string }{
		{"disjoint", "[192.168.60.0/24, 2001:db8:60::/48]", ""},
		{"inside the LAN /64", "[2001:db8:20::/80]", "lan.ipv6 2001:db8:20::/64 overlaps vpn peer"},
		{"covers the LAN /64", "[2001:db8:20::/48]", "lan.ipv6 2001:db8:20::/64 overlaps vpn peer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := string(b)
			if !strings.Contains(s, old) || !strings.Contains(s, lan) {
				t.Fatal("example changed")
			}
			s = strings.Replace(strings.Replace(s, old, "remote_prefixes: "+tc.rp, 1), lan, lanV6, 1)
			doc, err := config.Parse([]byte(s))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "\n")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}
