// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-HE-4 (report-63). TestHE_RHE4_Report63_BrokerEndpointCheckReachesTheWAN: tunnelbroker.net pings the new IPv4 endpoint from its checker
// 66.220.2.74 before it accepts an update, and answers `good 127.0.0.1` without changing anything when no reply comes. A WAN whose wan_to_local
// leaves out icmp (the first field unit's) dropped that ping, so the update could never succeed. With `update` set the WAN accepts echo-request
// from the checker, rate-limited, right after the tunnel server's own ping; without `update` (a static endpoint) it does not.
func TestHE_RHE4_Report63_BrokerEndpointCheckReachesTheWAN(t *testing.T) {
	const rule = `iifname "wan0" ip saddr 66.220.2.74 meta l4proto icmp icmp type echo-request limit rate 5/second accept comment "tunnelbroker.net endpoint check (the update is refused without a reply)"`
	nft := rqFile(t, rqPlan(t, "gateway-6in4", ""), "/etc/dmz/nftables.nft")
	rqOrder(t, "6in4", nft,
		`iifname "wan0" ip saddr 216.66.22.2 meta l4proto icmp icmp type echo-request limit rate 5/second accept comment "tunnel broker reachability ping"`, rule)
	static := mustFile(t, renderMut(t, "gateway-6in4",
		[2]string{"      update: {tunnel_id: 123456, username: heuser, password_file: /etc/dmz/he/update.secret}\n", ""},
		[2]string{"  address: dhcp\n", "  address: 198.51.100.7/24\n  gateway: 198.51.100.1\n"}), "/etc/dmz/nftables.nft")
	if strings.Contains(static, "66.220.2.74") {
		t.Error("a tunnel without update (a static endpoint) must not open the WAN to the checker")
	}
}
