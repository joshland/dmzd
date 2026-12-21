// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// uplinksDoc is the standalone example (WAN wan0 on 203.0.113.2/29, LAN lan0 on 10.10.0.1/24) in schema 2 with wanExtra added to wan and tail appended.
func uplinksDoc(t *testing.T, wanExtra, tail string) []string {
	t.Helper()
	base := routesBase(t)
	if wanExtra != "" {
		base = strings.Replace(base, "  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n"+wanExtra, 1)
	}
	doc, err := config.Parse([]byte(base + "\nschema_version: 2\n" + tail))
	if err != nil {
		t.Fatal(err)
	}
	return Validate(doc)
}

// TestUplinks_RMWAN1_Validation covers the `uplinks` section and the WAN's tier and check: what is accepted and every refusal of R-MWAN-1.
func TestUplinks_RMWAN1_Validation(t *testing.T) {
	for _, tc := range []struct{ name, wan, tail, want string }{
		{"static uplink", "", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:03'}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n", ""},
		{"dhcp uplink, tier and check", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, tier: 1, dhcp_servers: [192.0.2.1], check: {targets: [gateway, public], interval: 500ms, down_after: 2s, up_after: 10s}}\n", ""},
		{"wan tier and check with uplinks", "  tier: 2\n  check: {targets: [9.9.9.9]}\n", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n", ""},
		{"wan tier without uplinks", "  tier: 2\n", "", "wan.tier: only in a document with uplinks"},
		{"wan check without uplinks", "  check: {}\n", "", "wan.check: only in a document with uplinks"},
		{"not a list", "", "uplinks: {name: wan1}\n", "uplinks: must be a non-empty list"},
		{"empty", "", "uplinks: []\n", "uplinks: must be a non-empty list"},
		{"name taken by the WAN", "", "uplinks:\n  - {name: wan0, match: {name: enp3s0}, address: dhcp}\n", "uplinks[0].name: 'wan0' is already the name of wan"},
		{"name taken by the LAN", "", "uplinks:\n  - {name: lan0, match: {name: enp3s0}, address: dhcp}\n", "is already the name of lan[0]"},
		{"two uplinks one name", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n  - {name: wan1, match: {name: enp4s0}, address: dhcp}\n", "uplinks[1].name: 'wan1' is already the name of uplinks[0]"},
		{"no name", "", "uplinks:\n  - {match: {name: enp3s0}, address: dhcp}\n", "uplinks[0].name: required"},
		{"the WAN's MAC", "", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:01'}, address: dhcp}\n", "is already the MAC of wan"},
		{"no match or link", "", "uplinks:\n  - {name: wan1, address: dhcp}\n", "uplinks[0].match: required"},
		{"undeclared link", "", "uplinks:\n  - {link: wan9, address: dhcp}\n", "uplinks[0].link: 'wan9' is not a declared link"},
		{"name with link", "", "links:\n  - {name: wan1, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\nuplinks:\n  - {name: wan1, link: wan1, address: dhcp}\n", "uplinks[0].name: not allowed with 'link'"},
		{"a declared link", "", "links:\n  - {name: wan1, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\nuplinks:\n  - {link: wan1, address: dhcp}\n", ""},
		{"no address", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}}\n", "uplinks[0].address: required"},
		{"static without gateway", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30}\n", "uplinks[0].gateway: required with a static address"},
		{"dhcp with gateway", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, gateway: 198.51.100.1}\n", "uplinks[0].gateway: not allowed with address 'dhcp'"},
		{"gateway outside", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 192.0.2.1}\n", "uplinks[0].gateway: 192.0.2.1 is outside 198.51.100.0/30"},
		{"/31", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/31, gateway: 198.51.100.3}\n", "uplinks[0].address: prefix must be /30 or larger"},
		{"overlaps the WAN", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 203.0.113.5/29, gateway: 203.0.113.1}\n", "uplinks[0].address: 203.0.113.0/29 overlaps wan"},
		{"overlaps the LAN", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 10.10.0.2/24, gateway: 10.10.0.254}\n", "overlaps lan[0] 10.10.0.0/24"},
		{"overlaps another uplink", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n  - {name: wan2, match: {name: enp4s0}, address: 198.51.100.1/24, gateway: 198.51.100.254}\n", "uplinks[1].address: 198.51.100.0/24 overlaps uplinks[0]"},
		{"dhcp_servers with static", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: 198.51.100.2/30, gateway: 198.51.100.1, dhcp_servers: [192.0.2.1]}\n", "uplinks[0].dhcp_servers: only with address 'dhcp'"},
		{"tier 0", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, tier: 0}\n", "uplinks[0].tier: must be an integer from 1 to 9"},
		{"bad check", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, check: {interval: 1h}}\n", "uplinks[0].check.interval: must be a duration"},
		{"unknown key", "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp, weight: 2}\n", "uplinks[0].weight: unknown key"},
		{"with flowtable", "", "performance: {flowtable: true}\nuplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n", "uplinks: not with performance.flowtable"},
		{"too many", "", "uplinks:\n" + strings.Repeat("  - {name: wanx, match: {name: enp3s0}, address: dhcp}\n", 15), "uplinks: at most 14 uplinks beside wan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(uplinksDoc(t, tc.wan, tc.tail), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestUplinks_RMWAN1_RefusedWithBirdAndV1 covers the refusals that need another part of the document changed: wan.mode bird and schema 1.
func TestUplinks_RMWAN1_RefusedWithBirdAndV1(t *testing.T) {
	up := "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n"
	base := strings.Replace(routesBase(t), "  mode: gateway\n", "  mode: bird\n", 1)
	base = strings.Replace(base, "  gateway: 203.0.113.1\n", "", 1)
	doc, err := config.Parse([]byte(base + "bird: {router_id: 203.0.113.2, config_file: /etc/bird.conf}\nschema_version: 2\n" + up))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "uplinks: not with wan.mode bird") {
		t.Errorf("bird: got %q", got)
	}
	doc, err = config.Parse([]byte(routesBase(t) + up))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "uplinks: needs schema_version: 2") {
		t.Errorf("v1: got %q", got)
	}
}

// TestUplinks_RMWAN1_Accepted: a document with an uplink validates; multi-WAN is built (the KVM bed, V30) and no longer refused.
func TestUplinks_RMWAN1_Accepted(t *testing.T) {
	if got := uplinksDoc(t, "", "uplinks:\n  - {name: wan1, match: {name: enp3s0}, address: dhcp}\n"); len(got) != 0 {
		t.Errorf("refused: %q", got)
	}
}

// TestInterfaces_RNET17_Validation covers `interfaces` (Q-NET-11 A): what is accepted and every refusal of R-NET-17.
func TestInterfaces_RNET17_Validation(t *testing.T) {
	ok := "interfaces:\n  - {name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24, '2001:db8:20::1/64'], routes: [{to: 10.30.0.0/16, via: 10.20.0.254}, {to: '2001:db8:30::/48', via: '2001:db8:20::fe'}]}\n"
	one := func(entry string) string { return "interfaces:\n  - " + entry + "\n" }
	for _, tc := range []struct{ name, tail, want string }{
		{"addresses and routes", ok, ""},
		{"a declared link", "links:\n  - {name: ens22, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\n" + one("{link: ens22, addresses: [10.21.0.1/24]}"), ""},
		{"beside an uplink", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:06'}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n" + ok, ""},
		{"not a list", "interfaces: {name: ens21}\n", "interfaces: must be a non-empty list"},
		{"empty", "interfaces: []\n", "interfaces: must be a non-empty list"},
		{"no name", one("{match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}"), "interfaces[0].name: required"},
		{"reserved name", one("{name: lan, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}"), "interfaces[0].name: 'lan' is reserved"},
		{"the WAN's name", one("{name: wan0, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}"), "'wan0' is already the name of wan"},
		{"an uplink's name", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:06'}, address: dhcp}\n" + one("{name: wan1, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24]}"), "'wan1' is already the name of uplinks[0]"},
		{"the WAN's MAC", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:01'}, addresses: [10.20.0.1/24]}"), "is already the MAC of wan"},
		{"an uplink's MAC", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:06'}, address: dhcp}\n" + one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:06'}, addresses: [10.20.0.1/24]}"), "is already the MAC of uplinks[0]"},
		{"two entries one MAC", ok + "  - {name: ens22, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.40.0.1/24]}\n", "interfaces[1].match.mac: aa:bb:cc:dd:ee:05 is already the MAC of interfaces[0]"},
		{"match by name", one("{name: ens21, match: {name: ens21}, addresses: [10.20.0.1/24]}"), "interfaces[0].match"},
		{"no match or link", one("{name: ens21, addresses: [10.20.0.1/24]}"), "interfaces[0].match: required"},
		{"name with link", "links:\n  - {name: ens22, kind: ethernet, match: {mac: 'aa:bb:cc:dd:ee:09'}}\n" + one("{name: ens22, link: ens22, addresses: [10.21.0.1/24]}"), "interfaces[0].name: not allowed with 'link'"},
		{"undeclared link", one("{link: ens29, addresses: [10.21.0.1/24]}"), "interfaces[0].link: 'ens29' is not a declared link"},
		{"no addresses", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}}"), "interfaces[0].addresses: required"},
		{"nine addresses", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24, 10.20.1.1/24, 10.20.2.1/24, 10.20.3.1/24, 10.20.4.1/24, 10.20.5.1/24, 10.20.6.1/24, 10.20.7.1/24, 10.20.8.1/24]}"), "interfaces[0].addresses: required: a list of 1 to 8"},
		{"no prefix", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1]}"), "interfaces[0].addresses[0]: not an address with a prefix"},
		{"network address", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.0/24]}"), "interfaces[0].addresses[0]: is the network/broadcast address"},
		{"two in one network", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24, 10.20.0.2/24]}"), "interfaces[0].addresses[1]: 10.20.0.2/24 is in the same network as 10.20.0.1/24"},
		{"overlaps the WAN", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [203.0.113.5/29]}"), "overlaps wan"},
		{"overlaps the LAN", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.10.0.9/24]}"), "overlaps lan[0] 10.10.0.0/24"},
		{"overlaps an uplink", "uplinks:\n  - {name: wan1, match: {mac: 'aa:bb:cc:dd:ee:06'}, address: 198.51.100.2/30, gateway: 198.51.100.1}\n" + one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [198.51.100.9/24]}"), "overlaps uplinks[0]"},
		{"overlaps another interface", ok + "  - {name: ens22, match: {mac: 'aa:bb:cc:dd:ee:07'}, addresses: [10.20.0.9/16]}\n", "interfaces[1].addresses[0]: 10.20.0.0/16 overlaps interfaces[0]"},
		{"default route", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 0.0.0.0/0, via: 10.20.0.254}]}"), "a default route belongs to the WAN or an uplink"},
		{"route into a zone", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 10.10.0.0/16, via: 10.20.0.254}]}"), "routes[0].to: 10.10.0.0/16 overlaps lan[0]"},
		{"via outside", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 10.30.0.0/16, via: 10.99.0.1}]}"), "routes[0].via: 10.99.0.1 is not in one of the interface's own networks"},
		{"via is the box", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 10.30.0.0/16, via: 10.20.0.1}]}"), "is not in one of the interface's own networks"},
		{"via of the other family", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 10.30.0.0/16, via: '2001:db8::1'}]}"), "is of the other address family"},
		{"route unknown key", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], routes: [{to: 10.30.0.0/16, via: 10.20.0.254, metric: 5}]}"), "routes[0].metric: unknown key"},
		{"unknown key", one("{name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24], dhcp: true}"), "interfaces[0].dhcp: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(uplinksDoc(t, "", tc.tail), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
	doc, err := config.Parse([]byte(routesBase(t) + ok))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "interfaces: needs schema_version: 2") {
		t.Errorf("schema 1: got %q", got)
	}
}

// Q-NET-12: `kind: dummy` is an interface with no NIC (a loopback address); a BGP neighbour's source may name it, or any interface with an IPv4
// address, and nothing else that is not an address or a zone.
func TestInterfaces_QNET12_DummyAndBGPSource(t *testing.T) {
	lo := "interfaces:\n  - {name: lo1, kind: dummy, addresses: [10.255.0.1/32]}\n"
	bgp := func(src string) string {
		return "routing:\n  router_id: 10.255.0.1\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: core0, address: 10.10.0.2, asn: 64513, source: " + src + "}\n"
	}
	for _, tc := range []struct{ name, tail, want string }{
		{"a dummy", lo, ""},
		{"a dummy as a BGP source", lo + bgp("lo1"), ""},
		{"an unknown source", lo + bgp("lo9"), "source: must be an IPv4 address of this node, the name of a LAN zone, or the name of an interface"},
		{"another kind", "interfaces:\n  - {name: lo1, kind: bridge, addresses: [10.255.0.1/32]}\n", "interfaces[0].kind: must be dummy"},
		{"a dummy with a MAC", "interfaces:\n  - {name: lo1, kind: dummy, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.255.0.1/32]}\n", "a dummy interface has no NIC"},
		{"a dummy over the LAN", "interfaces:\n  - {name: lo1, kind: dummy, addresses: [10.10.0.77/32]}\n", "overlaps lan[0]"},
		{"a dummy named like the WAN", "interfaces:\n  - {name: wan0, kind: dummy, addresses: [10.255.0.1/32]}\n", "'wan0' is already the name of wan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(uplinksDoc(t, "", tc.tail), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}
