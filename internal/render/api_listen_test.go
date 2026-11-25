// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-API-14 (Q-API-3). TestAPI_RAPI14_ListenOpensItsPortOnThatLanOnly: `api.listen` admits tcp to the listen address and port on the LAN that carries
// the address, for either family, and nowhere else: no WAN rule, no rule without the section, and the model names the LAN device.
func TestAPI_RAPI14_ListenOpensItsPortOnThatLanOnly(t *testing.T) {
	for _, tc := range []struct{ name, listen, rule string }{
		{"IPv4", "10.20.0.2:9443", `iifname "lan0" ip daddr 10.20.0.2 tcp dport 9443 accept comment "lan dmzd api listener (api.listen)"`},
		{"IPv6", "'[2001:470:1f0f:abc::2]:8443'", `iifname "lan0" ip6 daddr 2001:470:1f0f:abc::2 tcp dport 8443 accept comment "lan dmzd api listener (api.listen)"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nft := rqFile(t, rqPlan(t, "gateway-ha-6in4", "api: {listen: "+tc.listen+"}\n"), "/etc/dmz/nftables.nft")
			if !strings.Contains(nft, tc.rule) {
				t.Fatalf("missing %s", tc.rule)
			}
			for _, ln := range strings.Split(nft, "\n") {
				if strings.Contains(ln, "api.listen") && !strings.Contains(ln, `iifname "lan0"`) {
					t.Errorf("api.listen rule off the LAN: %s", ln)
				}
			}
		})
	}
	if base := rqFile(t, rqPlan(t, "gateway-ha-6in4", ""), "/etc/dmz/nftables.nft"); strings.Contains(base, "api.listen") {
		t.Error("no api section must render no listener rule")
	}
}
