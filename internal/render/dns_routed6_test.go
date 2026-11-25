// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-DNS-7, R-RT-7 (report-65). TestDNS_RDNS7_Report65_RoutedIPv6NetworkMayAsk: an IPv6 network routed behind a LAN (`routes:` with an IPv6 `to` via a
// router on the LAN) is a legal source on that LAN in the firewall (R-RT-7), so its clients reach dnsdist; dnsdist's ACL must hold it too, or their
// queries are dropped without an answer (the first field unit: clients behind the core router got no DNS over IPv6). IPv4 routes were in the ACL already.
func TestDNS_RDNS7_Report65_RoutedIPv6NetworkMayAsk(t *testing.T) {
	const routed = "2001:470:1f0f:1::/64"
	p := rqPlan(t, "gateway-ha-6in4", "routes:\n  - {to: \""+routed+"\", via: \"2001:470:1f0f:abc::a\"}\n  - {to: 10.30.0.0/24, via: 10.20.0.11}\n")
	nft := rqFile(t, p, "/etc/dmz/nftables.nft")
	if !strings.Contains(nft, routed) {
		t.Fatalf("precondition: the firewall must accept %s on the LAN (R-RT-7)", routed)
	}
	data := rqFile(t, p, dnsdistData)
	for _, want := range []string{routed, "10.30.0.0/24", "2001:470:1f0f:abc::/64"} {
		if !strings.Contains(data, `"`+want+`"`) {
			t.Errorf("dnsdist's zone nets (its ACL) lack %s:\n%s", want, data)
		}
	}
}
