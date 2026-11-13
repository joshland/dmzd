// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// TestHALink_RSW44_EveryPairIsLinkLocal: R-SW-44, Q-HA-22. A pair that never says `ha.link` (every HA reference example) runs the IPv6 link-local
// transport: the HA interface keeps its kernel fe80:: address, its IPv6 sysctls are set, and both rulesets accept ND and the heartbeat on it.
func TestHALink_RSW44_EveryPairIsLinkLocal(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-6in4", "gateway-bird-ha", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		t.Run(ex, func(t *testing.T) {
			p := rqPlan(t, ex, "")
			if n := rqFile(t, p, "/etc/systemd/network/10-dmz-ha.network"); !strings.Contains(n, "LinkLocalAddressing=ipv6") {
				t.Errorf("ha0 has no link-local addressing:\n%s", n)
			}
			s := rqFile(t, p, "/etc/sysctl.d/90-dmz.conf")
			for _, k := range []string{"net.ipv6.conf.ha0.disable_ipv6 = 0", "net.ipv6.conf.ha0.accept_ra = 0", "net.ipv6.conf.ha0.addr_gen_mode = 0"} {
				if !strings.Contains(s, k) {
					t.Errorf("sysctl lacks %q", k)
				}
			}
			for _, f := range []string{paths.NftFile, paths.NftHold} {
				got := rqFile(t, p, f)
				for _, r := range []string{
					`iifname "ha0" meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`,
					`iifname "ha0" ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::1 } udp dport 7946 accept`,
				} {
					if !strings.Contains(got, r) {
						t.Errorf("%s lacks %q", f, r)
					}
				}
			}
		})
	}
}
