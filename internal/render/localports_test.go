// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestLocalPorts_RFW41_RenderOnTheZoneInterface: each firewall.local_ports entry becomes an accept rule in the input chain on the LAN interface of
// every zone it names (all zones when `zones` is absent), with its `from` networks as an anonymous set, and never on the WAN (R-FW-41).
func TestLocalPorts_RFW41_RenderOnTheZoneInterface(t *testing.T) {
	const anchor = "  lan_to_local: [ssh, dhcp, dns, icmp]\n"
	for _, tc := range []struct {
		name    string
		entries string
		want    []string
		absent  []string
	}{
		{"every zone", "    - {proto: tcp, port: 8080}\n",
			[]string{`iifname "v20" tcp dport 8080 accept comment "lan office local tcp 8080"`, `iifname "v30" tcp dport 8080 accept comment "lan guest local tcp 8080"`}, nil},
		{"one zone, sources, a range, a comment", "    - {proto: udp, port: 161-162, from: [10.20.0.0/28, 10.20.0.64/26], zones: [office], comment: snmp}\n",
			[]string{`iifname "v20" ip saddr { 10.20.0.0/28, 10.20.0.64/26 } udp dport 161-162 accept comment "lan office local udp 161-162: snmp"`},
			[]string{`iifname "v30" ip saddr { 10.20`, `iifname "v30" udp dport 161`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nft := rqFile(t, rqPlanEdit(t, "gateway-multi-lan", func(s string) string {
				if !strings.Contains(s, anchor) {
					t.Fatal("anchor missing from the example")
				}
				return strings.Replace(s, anchor, anchor+"  local_ports:\n"+tc.entries, 1)
			}), "/etc/dmz/nftables.nft")
			for _, w := range tc.want {
				if !strings.Contains(nft, w) {
					t.Errorf("missing %s", w)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(nft, a) {
					t.Errorf("unexpected %s", a)
				}
			}
			for _, ln := range strings.Split(nft, "\n") {
				if strings.Contains(ln, "local tcp") || strings.Contains(ln, "local udp") {
					if strings.Contains(ln, `"wan0"`) {
						t.Errorf("local port rule on the WAN: %s", ln)
					}
					// it sits before the input chain's final drop
					if strings.Contains(ln, "drop") {
						t.Errorf("a local port rule must accept: %s", ln)
					}
				}
			}
		})
	}
	// the default renders nothing new
	base := rqFile(t, rqPlan(t, "gateway-multi-lan", ""), "/etc/dmz/nftables.nft")
	if strings.Contains(base, " local tcp") || strings.Contains(base, " local udp") {
		t.Error("no local_ports must render no rule")
	}
}

// TestLocalPorts_RFW41_BeforeTheZoneDrop: the accept comes before the input chain's closing `jump drop_log`.
func TestLocalPorts_RFW41_BeforeTheZoneDrop(t *testing.T) {
	const anchor = "  lan_to_local: [ssh, dhcp, dns, icmp]\n"
	nft := rqFile(t, rqPlanEdit(t, "gateway-multi-lan", func(s string) string {
		return strings.Replace(s, anchor, anchor+"  local_ports:\n    - {proto: tcp, port: 8080}\n", 1)
	}), "/etc/dmz/nftables.nft")
	rule := strings.Index(nft, "local tcp 8080")
	drop := strings.LastIndex(nft[:strings.Index(nft, "chain forward")], "jump drop_log")
	if rule < 0 || drop < 0 || rule > drop {
		t.Errorf("rule at %d, input drop_log at %d", rule, drop)
	}
}
