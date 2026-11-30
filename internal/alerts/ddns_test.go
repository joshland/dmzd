// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// TestDDNSConds_RDNS30: AL-DDNS-1 per failing name, a warning after 15 minutes, the provider's answer in the reason; none without failures.
func TestDDNSConds_RDNS30(t *testing.T) {
	if c := DDNSConds(nil); len(c) != 0 {
		t.Errorf("no failure: %+v", c)
	}
	c := DDNSConds([]DDNSFailure{{Name: "vpn.example.com", IP: "198.51.100.7", Result: "Route53 answered HTTP 403 AccessDenied: no"}, {Name: "home.example.com", IP: "198.51.100.7", Result: "cannot reach Route53: timeout"}})
	if len(c) != 2 || c[0].Subject != "home.example.com" || c[1].Subject != "vpn.example.com" {
		t.Fatalf("%+v", c)
	}
	for _, x := range c {
		if x.ID != "AL-DDNS-1" || x.Severity != "warning" || x.Class != Problem || x.For != DDNSFor || x.Req != "R-DNS-30" {
			t.Errorf("%+v", x)
		}
	}
	if !strings.Contains(c[1].Reason, "HTTP 403 AccessDenied") || !strings.Contains(c[1].Reason, "dmzctl ddns status") {
		t.Errorf("reason: %s", c[1].Reason)
	}
}
