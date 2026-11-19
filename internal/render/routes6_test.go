// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestRoutes_RRT5_7_IPv6: an IPv6 static route is resolved to the zone whose /64 holds the next hop (R-RT-5), rendered as a
// networkd [Route] in that zone's .network (R-RT-2), its network is a legal IPv6 source on that zone (R-RT-7) and an inbound
// pinhole may name a host in it (R-RT-3).
func TestRoutes_RRT5_7_IPv6(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-ipv6.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), `{to: "2001:db8:20::50"`, `{to: "2001:db8:77::50"`, 1) +
		"\nschema_version: 2\nroutes:\n  - {to: \"2001:db8:77::/48\", via: \"2001:db8:20::2\", metric: 50}\n"
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Routes) != 1 || m.Routes[0].Zone != "lan0" {
		t.Fatalf("route zone = %+v, want lan0 (R-RT-5)", m.Routes)
	}
	if got := routesOf(m, "lan0"); !strings.Contains(got, "Destination=2001:db8:77::/48\nGateway=2001:db8:20::2\nMetric=50\n") {
		t.Errorf("no IPv6 [Route] (R-RT-2): %q", got)
	}
	out := nft(m)
	asp := chainText(t, out, "chain antispoof")
	if !strings.Contains(asp, `ip6 saddr != { 2001:db8:20::/64, 2001:db8:77::/48, fe80::/10, ::/128 }`) {
		t.Errorf("the routed network is not a legal IPv6 source (R-RT-7):\n%s", asp)
	}
	if !strings.Contains(chainText(t, out, "chain forward"), `ip6 daddr 2001:db8:77::50`) {
		t.Errorf("pinhole into the routed network missing (R-RT-3)")
	}
}
