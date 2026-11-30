// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// The two R-DHCP-15 rules as each HA example with DHCP must render them: its LAN VIPs, then the relay (sport 67) and the client (sport 68) rule.
var dhcpVIPExamples = map[string]string{
	"gateway-ha-6in4":                 "10.20.0.1",
	"gateway-ha-shared-wan":           "10.20.0.1",
	"gateway-ha-shared-wan-lab":       "10.20.0.1",
	"gateway-ha-shared-wan-secondary": "10.20.0.1",
	"gateway-ha-vpn":                  "10.10.0.254, 10.10.1.254", // ha.vip.lan and the secondary VIP in the LAN's second network; not 203.0.113.6 (WAN)
}

func dhcpVIPRules(vips string) [2]string {
	m := "meta pkttype host ip daddr { " + vips + " }"
	return [2]string{
		m + ` udp sport 67 udp dport 67 counter name dhcp_relay_to_vip update @dhcp_relay_to_vip_src { ip saddr } comment "R-DHCP-15: a relay sends DHCP to the VIP; count only, point it at the nodes' own addresses"`,
		m + ` udp sport 68 udp dport 67 counter name dhcp_client_to_vip update @dhcp_client_to_vip_src { ip saddr } comment "R-DHCP-15: a client sends DHCP to the VIP; count only"`,
	}
}

// R-DHCP-15. TestDhcpToVip_RDHCP15_EveryHANodeWithDHCPCounts: every HA example with a zone Kea serves renders the two named counters, the two sender sets
// (dynamic, an hour) and the two counting rules right after `iif "lo" accept`, before any rule that accepts or drops; both roles render them (the rule does not
// depend on the role: only the node holding the VIP receives unicast to it). The rendered output and the committed golden both carry them.
func TestDhcpToVip_RDHCP15_EveryHANodeWithDHCPCounts(t *testing.T) {
	for ex, vips := range dhcpVIPExamples {
		t.Run(ex, func(t *testing.T) {
			r := dhcpVIPRules(vips)
			for _, role := range []string{"primary", "secondary"} {
				p := rqPlanEdit(t, ex, func(s string) string {
					return regexp.MustCompile(`(?m)^  role: \w+`).ReplaceAllString(s, "  role: "+role)
				})
				nft := rqFile(t, p, paths.NftFile)
				for _, want := range []string{
					"    counter dhcp_relay_to_vip {\n    }\n", "    counter dhcp_client_to_vip {\n    }\n",
					"    set dhcp_relay_to_vip_src {\n        type ipv4_addr\n        size 1024\n        flags dynamic,timeout\n        timeout 1h\n    }\n",
					"    set dhcp_client_to_vip_src {\n        type ipv4_addr\n        size 1024\n        flags dynamic,timeout\n        timeout 1h\n    }\n",
				} {
					if !strings.Contains(nft, want) {
						t.Errorf("%s: missing %q", role, want)
					}
				}
				rqOrder(t, ex+" "+role, nft, "chain input {", "        iif \"lo\" accept\n        "+r[0]+"\n        "+r[1]+"\n        ct state invalid drop\n")
			}
			b, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden", ex, "etc__dmz__nftables.nft"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), r[0]) || !strings.Contains(string(b), r[1]) {
				t.Errorf("the golden of %s lacks the R-DHCP-15 rules", ex)
			}
		})
	}
}

// R-DHCP-15. TestDhcpToVip_RDHCP15_CountOnlyNeverBroadcast: the rules carry no verdict (no accept, drop, reject, jump, goto, return, queue), match only
// `meta pkttype host` and only the VIPs as destination, never 255.255.255.255 or a subnet broadcast; a node without HA, and an HA pair that serves no DHCP,
// renders none of it.
func TestDhcpToVip_RDHCP15_CountOnlyNeverBroadcast(t *testing.T) {
	verdict := regexp.MustCompile(`\b(accept|drop|reject|jump|goto|return|queue)\b`)
	for ex, vips := range dhcpVIPExamples {
		for _, r := range dhcpVIPRules(vips) {
			body, _, _ := strings.Cut(r, ` comment "`)
			if verdict.MatchString(body) {
				t.Errorf("%s: the rule has a verdict: %s", ex, body)
			}
			if !strings.HasPrefix(body, "meta pkttype host ip daddr { ") {
				t.Errorf("%s: the rule is not limited to unicast to the VIPs: %s", ex, body)
			}
			if strings.Contains(body, "255") || strings.Contains(body, "broadcast") || strings.Contains(body, "/") {
				t.Errorf("%s: the rule names a broadcast address or a network: %s", ex, body)
			}
		}
		p := rqPlan(t, ex, "")
		if h := rqFile(t, p, paths.NftHold); strings.Contains(h, "dhcp_") {
			t.Errorf("%s: the hold ruleset carries the DHCP-to-VIP counters (R-FW-5 allows none)", ex)
		}
	}
	for _, ex := range []string{"gateway-standalone", "gateway-multi-lan", "gateway-bird-ha"} {
		if nft := rqFile(t, rqPlan(t, ex, ""), paths.NftFile); strings.Contains(nft, "dhcp_relay_to_vip") || strings.Contains(nft, "dhcp_client_to_vip") {
			t.Errorf("%s (no HA, or no served DHCP) renders the DHCP-to-VIP counters", ex)
		}
	}
}

// R-FW-14, R-DHCP-15. TestStripCounter_RFW14_NamedCounterStays: rule_counters: false strips the input chain's anonymous counters and keeps the
// DHCP-to-VIP rules as written (their counter is a named one).
func TestStripCounter_RFW14_NamedCounterStays(t *testing.T) {
	nft := rqFile(t, rqPlan(t, "gateway-ha-vpn", "performance:\n  rule_counters: false\n"), paths.NftFile)
	for _, r := range dhcpVIPRules(dhcpVIPExamples["gateway-ha-vpn"]) {
		if !strings.Contains(nft, r) {
			t.Errorf("rule_counters: false lost the named counter:\n%s", r)
		}
	}
}
