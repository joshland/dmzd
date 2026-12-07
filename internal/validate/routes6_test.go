// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestRoutes_RRT5_6_IPv6 covers IPv6 static routes: the next hop inside one zone's /64 (R-RT-5) and the overlap errors with the
// zone prefix, the static WAN network, the 6in4 tunnel prefix and other routes (R-RT-6).
func TestRoutes_RRT5_6_IPv6(t *testing.T) {
	v2 := "\nschema_version: 2\nroutes:\n"
	for _, tc := range []struct{ name, base, routes, want string }{
		{"valid", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: \"2001:db8:20::2\"}\n", ""},
		{"via outside every zone", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: \"2001:db8:21::2\"}\n", "routes[0].via: 2001:db8:21::2 is not inside a directly attached LAN zone"},
		{"link-local via", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: \"fe80::2\"}\n", "routes[0].via: fe80::2 is not inside a directly attached LAN zone"},
		{"overlaps the zone prefix", "gateway-ipv6", "  - {to: \"2001:db8:20::/80\", via: \"2001:db8:20::2\"}\n", "routes[0].to: 2001:db8:20::/80 overlaps the LAN zone lan0"},
		{"overlaps the static WAN network", "gateway-ipv6", "  - {to: \"2001:db8:ffff::/48\", via: \"2001:db8:20::2\"}\n", "routes[0].to: 2001:db8:ffff::/48 overlaps the WAN network 2001:db8:ffff::/64"},
		{"overlaps the tunnel prefix", "gateway-6in4", "  - {to: \"2001:470:1f0e::/48\", via: \"2001:470:1f0f:abc::2\"}\n", "routes[0].to: 2001:470:1f0e::/48 overlaps the WAN network 2001:470:1f0e:abc::/64"},
		{"same to twice", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: \"2001:db8:20::2\"}\n  - {to: \"2001:db8:77::/48\", via: \"2001:db8:20::3\"}\n", "routes[1].to: duplicate of routes[0]"},
		{"nested routes behind one zone (Q-RT-2)", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: \"2001:db8:20::2\"}\n  - {to: \"2001:db8:77:1::/64\", via: \"2001:db8:20::3\"}\n", ""}, // Q-RT-2: nested behind one zone
		{"IPv4 via for an IPv6 to", "gateway-ipv6", "  - {to: \"2001:db8:77::/48\", via: 10.20.0.2}\n", "routes[0].via: must be the same address family as to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := os.ReadFile("../../reference/examples/" + tc.base + ".yml")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.Parse([]byte(string(b) + v2 + tc.routes))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
