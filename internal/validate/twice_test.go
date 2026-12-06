// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"
)

const twiceBase = `hostname: fw-a
wan:
  NAME
  match: {mac: '52:54:00:00:00:01'}
  address: 203.0.113.2/24
  gateway: 203.0.113.1
  IPV6
lan:
  match: {mac: '52:54:00:00:00:02'}
  address: 10.10.0.1/24
  dhcp: {range: 10.10.0.100 - 10.10.0.200}
  to_local: LANLOCAL
firewall:
  wan_to_local: WANLOCAL
VPN
`

func twiceDoc(name, ipv6, lanLocal, wanLocal, vpn string) string {
	return strings.NewReplacer("NAME", name, "IPV6", ipv6, "LANLOCAL", lanLocal, "WANLOCAL", wanLocal, "VPN", vpn).Replace(twiceBase)
}

const he = `ipv6: {mode: tunnel, tunnel: {type: he, server_ipv4: 198.51.100.1, client_ipv6: '2001:db8::2/64', server_ipv6: '2001:db8::1'}}`

func twoTunnels(a, b string) string {
	return "vpn:\n  s:\n    transit: 10.99.0.0/30\n    tunnels:\n" +
		"    - {name: " + a + ", listen_port: 51820, address: 10.9.0.1/24}\n" +
		"    - {name: " + b + ", listen_port: 51821, address: 10.9.1.1/24}\n"
}

// TestTwice_RVAL455_RVAL456: a service listed twice in a to_local list is refused (Q-VAL-8); two tunnel names that meet once '-' becomes '_' are refused,
// and so is a WAN name that makes he-<name> longer than 15 characters (Q-VAL-9). Each error case was accepted before.
func TestTwice_RVAL455_RVAL456(t *testing.T) {
	for _, tc := range []struct{ name, doc, want, not string }{
		{"distinct services", twiceDoc("", "", "[ssh, dns]", "[icmp, ssh]", ""), "", "listed twice"},
		{"R-VAL-455 lan.to_local", twiceDoc("", "", "[ssh, dns, ssh]", "[icmp]", ""), "lan.to_local: 'ssh' is listed twice", ""},
		{"R-VAL-455 firewall.wan_to_local", twiceDoc("", "", "[ssh]", "[icmp, icmp]", ""), "firewall.wan_to_local: 'icmp' is listed twice", ""},
		{"R-VAL-456 tunnels apart", twiceDoc("", "", "[ssh]", "[icmp]", twoTunnels("wg-r0", "wg-r1")), "", "set name"},
		{"R-VAL-456 tunnels meet", twiceDoc("", "", "[ssh]", "[icmp]", twoTunnels("wg-r0", "wg_r0")),
			"vpn.s.tunnels[wg_r0].name: 'wg_r0' and 'wg-r0' both become the firewall set name src_wg_r0; rename one", ""},
		{"R-VAL-456 he name fits", twiceDoc("name: wanuplink001", he, "[ssh]", "[icmp]", ""), "", "longer than 15"},
		{"R-VAL-456 he name too long", twiceDoc("name: wanuplink0001", he, "[ssh]", "[icmp]", ""),
			"wan.ipv6.tunnel: the tunnel interface he-wanuplink0001 is longer than 15 characters; shorten wan.name to 12 characters at most", ""},
	} {
		got := validateText(t, tc.doc)
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q in %q", tc.name, tc.want, got)
		}
		if tc.not != "" && strings.Contains(got, tc.not) {
			t.Errorf("%s: unexpected %q in %q", tc.name, tc.not, got)
		}
	}
}

// TestTwice_RVAL455_NoExampleListsTwice: no shipped example trips the new refusals (the goldens stay valid).
func TestTwice_RVAL455_NoExampleListsTwice(t *testing.T) {
	ex, _ := os.ReadDir("../../reference/examples")
	for _, e := range ex {
		if !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, err := os.ReadFile("../../reference/examples/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if got := validateText(t, string(b)); strings.Contains(got, "listed twice") || strings.Contains(got, "both become") || strings.Contains(got, "he-") && strings.Contains(got, "longer than 15") {
			t.Errorf("%s: %s", e.Name(), got)
		}
	}
}

// TestTunnelLocal_RVAL457: an explicit wan.ipv6.tunnel.local_ipv4 is unicast and, on a static WAN without HA, an address of the WAN (Q-VAL-6).
// Each error case was accepted before (the value was only parsed).
func TestTunnelLocal_RVAL457(t *testing.T) {
	tun := func(local, secondary string) string {
		d := twiceDoc("", `ipv6: {mode: tunnel, tunnel: {type: he, server_ipv4: 198.51.100.1, client_ipv6: '2001:db8::2/64', server_ipv6: '2001:db8::1', local_ipv4: `+local+`}}`, "[ssh]", "[icmp]", "")
		if secondary != "" {
			d = strings.Replace(d, "  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n  secondary: ["+secondary+"]\n", 1)
		}
		return d
	}
	for _, tc := range []struct{ name, doc, want string }{
		{"the WAN address", tun("203.0.113.2", ""), ""},
		{"a WAN secondary", tun("203.0.113.7", "203.0.113.7/24"), ""},
		{"not a WAN address", tun("203.0.113.9", ""), "wan.ipv6.tunnel.local_ipv4: 203.0.113.9 is not an address of the WAN (wan.address 203.0.113.2 or a wan.secondary)"},
		{"multicast", tun("224.0.0.5", ""), "wan.ipv6.tunnel.local_ipv4: 224.0.0.5 must be a unicast address"},
		{"loopback", tun("127.0.0.1", ""), "wan.ipv6.tunnel.local_ipv4: 127.0.0.1 must be a unicast address"},
	} {
		got := validateText(t, tc.doc)
		if tc.want == "" && strings.Contains(got, "local_ipv4") {
			t.Errorf("%s: %s", tc.name, got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q in %q", tc.name, tc.want, got)
		}
	}
}

// TestUntagged_RVAL458: a bridge member's untagged VLAN must be one it carries (in vlans or its pvid), else it renders nothing (Q-NET-3). The error
// case was accepted before.
func TestUntagged_RVAL458(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-bond-bridge.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	const member = "{link: eth-x, pvid: 20, untagged: [20]}"
	if !strings.Contains(base, member) {
		t.Fatal("the example changed: " + member)
	}
	for _, tc := range []struct{ name, member, want string }{
		{"the pvid", member, ""},
		{"in vlans", "{link: eth-x, vlans: [30], untagged: [30]}", ""},
		{"carried nowhere", "{link: eth-x, pvid: 20, untagged: [40]}", "links[2].members[1].untagged: VLAN 40 is in neither vlans nor pvid of this member, so it would render nothing"},
	} {
		got := validateText(t, strings.Replace(base, member, tc.member, 1))
		if tc.want == "" && strings.Contains(got, "untagged") {
			t.Errorf("%s: %s", tc.name, got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q in %q", tc.name, tc.want, got)
		}
	}
}
