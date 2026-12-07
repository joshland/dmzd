// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// routesBase is the standalone example (one LAN zone lan0 on 10.10.0.1/24, WAN on 203.0.113.2/29, a forward to 10.10.0.10) without schema_version.
func routesBase(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRoutes_RRT1 covers the validation of the routes section: overlap, via, duplicate to and the field checks.
func TestRoutes_RRT1(t *testing.T) {
	v2 := "\nschema_version: 2\nroutes:\n"
	for _, tc := range []struct{ name, routes, want string }{
		{"valid via lan0", "  - {to: 10.77.0.0/16, via: 10.10.0.2}\n", ""},
		{"valid named, metric, zone", "  - {to: 10.77.0.0/16, via: 10.10.0.2, zone: lan0, metric: 100, name: core}\n", ""},
		{"IPv6 to with IPv4 via", "  - {to: 2001:db8:77::/48, via: 10.10.0.2}\n", "routes[0].via: must be the same address family as to"},
		{"inside the LAN zone", "  - {to: 10.10.0.0/25, via: 10.10.0.2}\n", "to: 10.10.0.0/25 overlaps the LAN zone lan0"},
		{"equal to the LAN zone", "  - {to: 10.10.0.0/24, via: 10.10.0.2}\n", "to: 10.10.0.0/24 overlaps the LAN zone lan0"},
		{"supernet of the LAN zone, next hop in it (Q-RT-2)", "  - {to: 10.10.0.0/16, via: 10.10.0.2}\n", ""},
		{"10/8 over the LAN zone and routes inside it (Q-RT-2)", "  - {to: 10.0.0.0/8, via: 10.10.0.2}\n  - {to: 10.77.0.0/16, via: 10.10.0.3}\n", ""},
		{"overlaps the WAN network", "  - {to: 203.0.113.0/24, via: 10.10.0.2}\n", "to: 203.0.113.0/24 overlaps the WAN network"},
		{"same to twice", "  - {to: 10.77.0.0/16, via: 10.10.0.2}\n  - {to: 10.77.0.0/16, via: 10.10.0.3}\n", "routes[1].to: duplicate of routes[0]"},
		{"a route inside another, same zone (Q-RT-2)", "  - {to: 10.77.0.0/16, via: 10.10.0.2}\n  - {to: 10.77.1.0/24, via: 10.10.0.3}\n", ""},
		{"a route inside another, the other way round (Q-RT-2)", "  - {to: 10.77.1.0/24, via: 10.10.0.3}\n  - {to: 10.77.0.0/16, via: 10.10.0.2}\n", ""},
		{"via outside every zone", "  - {to: 10.77.0.0/16, via: 192.0.2.1}\n", "routes[0].via: 192.0.2.1 is not inside a directly attached LAN zone"},
		{"via is this node", "  - {to: 10.77.0.0/16, via: 10.10.0.1}\n", "routes[0].via: is this node's own address"},
		{"unknown zone", "  - {to: 10.77.0.0/16, via: 10.10.0.2, zone: lan9}\n", "routes[0].zone: no LAN zone lan9"},
		{"metric out of range", "  - {to: 10.77.0.0/16, via: 10.10.0.2, metric: 0}\n", "routes[0].metric: must be an integer from 1 to 65535"},
		{"to without prefix", "  - {to: 10.77.0.1/16, via: 10.10.0.2}\n", "routes[0].to: 10.77.0.1/16 has host bits set"},
		{"unknown key", "  - {to: 10.77.0.0/16, via: 10.10.0.2, colour: red}\n", "routes[0].colour: unknown key"},
		{"via required", "  - {to: 10.77.0.0/16}\n", "routes[0].via: required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(routesBase(t) + v2 + tc.routes))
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

// TestRoutes_RRT4: a v1 document with routes is refused.
func TestRoutes_RRT4(t *testing.T) {
	doc, err := config.Parse([]byte(routesBase(t) + "routes:\n  - {to: 10.77.0.0/16, via: 10.10.0.2}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "routes: needs schema_version: 2") {
		t.Errorf("v1 routes not refused: %q", got)
	}
}

// TestRoutes_RRT3: a port forward may name a host in a route's to; without the route it is refused.
func TestRoutes_RRT3(t *testing.T) {
	base := strings.Replace(routesBase(t), "to: 10.10.0.10,", "to: 10.77.0.10,", 1)
	for _, tc := range []struct{ name, yml, want string }{
		{"forward to a routed host", "\nschema_version: 2\nroutes:\n  - {to: 10.77.0.0/16, via: 10.10.0.2}\n", ""},
		{"forward outside LAN and routes", "\nschema_version: 2\n", "firewall.port_forwards[0].to: 10.77.0.10 is outside the LAN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(base + tc.yml))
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
