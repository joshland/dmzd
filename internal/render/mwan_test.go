// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"
)

// mwanDoc is the standalone example (WAN wan0 203.0.113.2/29 via 203.0.113.1) with a static uplink wan1 and a DHCP uplink wan2 on tier 3.
func mwanDoc(t *testing.T) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return renderDoc(t, string(b)+"schema_version: 2\nuplinks:\n"+
		"  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:03'}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n"+
		"  - {name: wan2, match: {name: enp4s0}, address: dhcp, tier: 3}\n")
}

// TestNetwork_RMWAN3_TablesAndRules: with uplinks each member's default route is in its own table (a static route there, RouteTable= for DHCP), each has
// its mark rule and its fallback rule, the WAN's file carries the main-table rule first, every member keeps its configuration through a carrier loss
// (the rules with it), and an uplink never holds the boot.
func TestNetwork_RMWAN3_TablesAndRules(t *testing.T) {
	f := mwanDoc(t)
	for name, want := range map[string]string{
		"10-dmz-wan.network": "# dmzd (wan).\n[Match]\nName=wan0\n\n[Network]\nAddress=203.0.113.2/29\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nIgnoreCarrierLoss=yes\n\n" +
			"[Route]\nGateway=203.0.113.1\nTable=200\n\n[RoutingPolicyRule]\nTable=main\nSuppressPrefixLength=0\nPriority=100\n\n" +
			"[RoutingPolicyRule]\nFirewallMark=256\nTable=200\nPriority=1000\n\n[RoutingPolicyRule]\nTable=200\nPriority=32000\n\n[Link]\nRequiredForOnline=routable\n",
		"10-dmz-uplink-wan1.link": "# dmzd (uplink wan1).\n[Match]\nMACAddress=aa:bb:cc:dd:ee:03\nType=!vlan bridge bond\n\n[Link]\nName=wan1\n",
		"10-dmz-uplink-wan1.network": "# dmzd (uplink wan1).\n[Match]\nName=wan1\n\n[Network]\nAddress=198.51.100.2/30\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nIgnoreCarrierLoss=yes\n\n" +
			"[Route]\nGateway=198.51.100.1\nTable=201\n\n[RoutingPolicyRule]\nFirewallMark=257\nTable=201\nPriority=1001\n\n[RoutingPolicyRule]\nTable=201\nPriority=32001\n\n[Link]\nRequiredForOnline=no\n",
		"10-dmz-uplink-wan2.link": "# dmzd (uplink wan2).\n[Match]\nOriginalName=enp4s0\n\n[Link]\nName=wan2\n",
		"10-dmz-uplink-wan2.network": "# dmzd (uplink wan2).\n[Match]\nName=wan2\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nIgnoreCarrierLoss=yes\n\n" +
			"[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\nRouteTable=202\n\n[RoutingPolicyRule]\nFirewallMark=258\nTable=202\nPriority=1002\n\n[RoutingPolicyRule]\nTable=202\nPriority=32002\n\n[Link]\nRequiredForOnline=no\n",
	} {
		if got := string(f["etc__systemd__network__"+name]); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

// TestNetwork_RMWAN3_DHCPWanTakesItsTable: a DHCP WAN beside uplinks puts its lease's routes in table 200.
func TestNetwork_RMWAN3_DHCPWanTakesItsTable(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(b), "  address: 203.0.113.2/29\n  gateway: 203.0.113.1\n", "  address: dhcp\n", 1)
	f := renderDoc(t, doc+"schema_version: 2\nuplinks:\n  - {name: wan1, match: {name: enp4s0}, address: dhcp}\n")
	got := string(f["etc__systemd__network__10-dmz-wan.network"])
	if !strings.Contains(got, "[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\nRouteTable=200\n") || strings.Contains(got, "Gateway=") {
		t.Errorf("wan:\n%s", got)
	}
}

// TestSysctl_RMWAN4_LooseOnEveryMember: src_valid_mark on, and rp_filter loose on each member only; nothing of it without uplinks.
func TestSysctl_RMWAN4_LooseOnEveryMember(t *testing.T) {
	got := string(mwanDoc(t)["etc__sysctl.d__90-dmz.conf"])
	if !strings.Contains(got, "net.ipv4.conf.all.src_valid_mark = 1\n-net.ipv4.conf.wan0.rp_filter = 2\n-net.ipv4.conf.wan1.rp_filter = 2\n-net.ipv4.conf.wan2.rp_filter = 2") ||
		!strings.Contains(got, "net.ipv4.conf.all.rp_filter = 1\n") {
		t.Errorf("sysctl:\n%s", got)
	}
	b, err := os.ReadFile("../../reference/golden/gateway-standalone/etc__sysctl.d__90-dmz.conf")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "src_valid_mark") {
		t.Error("the single-WAN golden has multi-WAN sysctl lines")
	}
}

// TestFirewall_RMWAN5_WanSideAndChains: every WAN-side rule names the uplinks too, a DHCP uplink admits its server, and the three chains come last with
// the inbound marks, the socket mark, the own-address pins in their own chain and the rendered pick; the box's own connection that leaves by another
// member is masqueraded.
func TestFirewall_RMWAN5_WanSideAndChains(t *testing.T) {
	nft := string(mwanDoc(t)["etc__dmz__nftables.nft"])
	for _, want := range []string{
		`iifname { "wan0", "wan1", "wan2" } meta l4proto icmp icmp type`,
		`iifname "wan2" ip saddr != 127.0.0.0/8 ip saddr != @lan_nets udp sport 67 udp dport 68 accept comment "uplink wan2 dhcp client"`,
		`iifname "lan0" oifname { "wan0", "wan1", "wan2" } accept comment "lan -> wan"`,
		`iifname { "wan0", "wan1", "wan2" } oifname "lan0" ip daddr 10.10.0.10 tcp dport 443 ct status dnat counter accept`,
		`iifname { "wan0", "wan1", "wan2" } tcp dport 443 counter dnat ip to 10.10.0.10:443`,
		`oifname { "wan0", "wan1", "wan2" } ip saddr @lan_nets counter masquerade comment "lan -> wan"`,
		`oifname { "wan0", "wan1", "wan2" } ip saddr @lan_nets counter name nat_leak drop`,
		`oifname { "wan0", "wan1", "wan2" } fib saddr type local fib saddr . oif type != local counter masquerade comment "the box's own connection leaves by another member: its address"`,
		"    chain mwan_pre {\n        type filter hook prerouting priority mangle; policy accept;\n" +
			`        iifname "wan0" ct state new ct mark set 0x100 comment "wan0: inbound stays on it"` + "\n" +
			`        iifname "wan1" ct state new ct mark set 0x101 comment "wan1: inbound stays on it"` + "\n" +
			`        iifname "wan2" ct state new ct mark set 0x102 comment "wan2: inbound stays on it"` + "\n" +
			"        ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick\n        meta mark set ct mark\n    }\n" +
			"    chain mwan_out {\n        type route hook output priority mangle; policy accept;\n" +
			`        ct state new meta mark != 0 ct mark set meta mark comment "a socket's own mark wins (the uplink checks)"` + "\n" +
			"        ct state new ct mark 0 jump mwan_own\n" +
			"        ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick\n        meta mark set ct mark\n    }\n" +
			"    chain mwan_own {\n" +
			`        ct state new ip saddr 203.0.113.2 ct mark set 0x100 comment "wan0: its own address leaves by it"` + "\n" +
			`        ct state new ip saddr 198.51.100.2 ct mark set 0x101 comment "wan1: its own address leaves by it"` + "\n    }\n" +
			"    chain mwan_pick {\n" + `        ct mark set 0x100 comment "uplink pick: wan0 (rendered)"` + "\n    }\n}\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n%s", want)
		}
	}
	if strings.Contains(nft, "ip daddr { 203.0.113.2") {
		t.Error("a port forward names addresses although wan2 has a DHCP address")
	}
	b, err := os.ReadFile("../../reference/golden/gateway-standalone/etc__dmz__nftables.nft")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "mwan") || strings.Contains(string(b), "ct mark") {
		t.Error("the single-WAN golden has multi-WAN rules")
	}
}
