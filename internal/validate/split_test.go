// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// splitDoc is a split-ha document (one zone, lan0 10.30.0.0/24 with a DHCP range and two reservations, two slices; the zone and the WAN name their network,
// no node address, R-SPLIT-12); each case replaces one text in it.
const splitDoc = `schema_version: 2
hostname: fw-a
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  name: wan0
  mode: gateway
  network: 203.0.113.0/29
  gateway: 203.0.113.1
lan:
  match: {mac: "aa:bb:cc:dd:ee:02"}
  name: lan0
  mode: flat
  network: 10.30.0.0/24
  dhcp:
    enabled: true
    range: 10.30.0.100 - 10.30.0.199
    reservations:
      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.30.0.20}
      - {hostname: camera, mac: "aa:bb:cc:00:00:02", ip: 10.30.0.160}
ha:
  enabled: true
  mode: split
  role: primary
  interface: {match: {mac: "aa:bb:cc:dd:ee:03"}, name: ha0, address: 192.168.255.1/30}
  peer: 192.168.255.2
  vrid: 20
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: /etc/dmz/ha/sync.key
  slices:
    - name: a
      owner: primary
      lan: {lan0: 10.30.0.2/24}
      wan: 203.0.113.3/29
      ranges: {lan0: 10.30.0.100 - 10.30.0.149}
      reservations: [10.30.0.20]
    - name: b
      owner: secondary
      lan: {lan0: 10.30.0.3/24}
      wan: 203.0.113.4/29
      ranges: {lan0: 10.30.0.150 - 10.30.0.199}
      reservations: [10.30.0.160]
firewall:
  lan_to_wan: allow
`

// R-SPLIT-1, R-SPLIT-2, R-SPLIT-3 (Q-HA-48). TestSplit_RSPLIT2_Validation: the document is clean, and each mistake in the slices gets its own error: an owner per node,
// every VIP inside its zone's network and nobody else's address, no VIP in two slices, one WAN VIP on every slice or none, client assignment that does not overlap.
func TestSplit_RSPLIT2_Validation(t *testing.T) {
	cases := []struct {
		name, old, new, want string // want "" = no error
	}{
		{"valid", "", "", ""},
		{"no WAN VIPs", "", "", "slice a has no WAN VIP (wan): every slice needs one"},
		{"a WAN VIP on one slice only", "      wan: 203.0.113.3/29\n", "", "slice a has no WAN VIP (wan): every slice needs one"},
		{"mode unknown", "mode: split", "mode: both", "ha.mode: must be 'active-standby' or 'split'"},
		{"slices without the mode", "  mode: split\n", "", "ha.slices: only with ha.mode: split"},
		{"ha.vip beside the slices", "  slices:\n", "  vip: {lan: 10.30.0.9/24}\n  slices:\n", "ha.vip: not used with ha.mode: split"},
		{"both nodes own a slice", "owner: secondary", "owner: primary", "each node owns at least one slice"},
		{"owner unknown", "owner: secondary", "owner: third", "ha.slices[1].owner"},
		{"one slice", "    - name: b\n      owner: secondary\n      lan: {lan0: 10.30.0.3/24}\n      wan: 203.0.113.4/29\n      ranges: {lan0: 10.30.0.150 - 10.30.0.199}\n      reservations: [10.30.0.160]\n", "", "at least 2 slices"},
		{"slice name twice", "name: b", "name: a", "'a' is used by another slice"},
		{"slice name bad", "name: b", "name: B_2", "ha.slices[1].name"},
		{"slice key unknown", "owner: secondary", "owner: secondary\n      colour: blue", "ha.slices[1].colour: unknown key"},
		{"VIP outside the zone", "lan: {lan0: 10.30.0.3/24}", "lan: {lan0: 10.31.0.3/24}", "must be in 10.30.0.0/24"},
		{"VIP is the network address", "lan: {lan0: 10.30.0.3/24}", "lan: {lan0: 10.30.0.0/24}", "ha.slices[1].lan.lan0"},
		{"WAN VIP is the network address", "wan: 203.0.113.4/29", "wan: 203.0.113.0/29", "is the network/broadcast address"},
		{"R-SPLIT-12 node address on the LAN", "  network: 10.30.0.0/24\n", "  network: 10.30.0.0/24\n  address: 10.30.0.1/24\n", "lan.address: not used with ha.mode: split"},
		{"R-SPLIT-12 node address on the WAN", "  network: 203.0.113.0/29\n", "  address: 203.0.113.2/29\n", "wan.address: not used with ha.mode: split"},
		{"R-SPLIT-12 secondary on the WAN", "  network: 203.0.113.0/29\n", "  network: 203.0.113.0/29\n  secondary: [203.0.113.5/29]\n", "wan.secondary: not used with ha.mode: split"},
		{"R-SPLIT-12 WAN by DHCP", "  network: 203.0.113.0/29\n", "  address: dhcp\n", "'dhcp' is not available with ha.mode: split"},
		{"R-SPLIT-12 network missing", "  network: 10.30.0.0/24\n", "", "lan.network: required with ha.mode: split"},
		{"R-SPLIT-12 host bits", "network: 10.30.0.0/24", "network: 10.30.0.1/24", "has host bits set: the network is 10.30.0.0/24"},
		{"R-SPLIT-12 too small", "network: 203.0.113.0/29", "network: 203.0.113.0/30", "prefix must be /29 or larger"},
		{"R-SPLIT-12 gateway outside", "gateway: 203.0.113.1", "gateway: 198.51.100.1", "the gateway must be on the WAN network"},
		{"R-SPLIT-10 BGP refused", "firewall:\n", "routing:\n  router_id: 10.30.0.2\n  bgp: {enabled: true, asn: 64512, neighbors: [{name: c, address: 10.30.0.9, asn: 64513}]}\nfirewall:\n", "routing.bgp: not supported with ha.mode: split yet"},
		{"VIP in two slices", "lan: {lan0: 10.30.0.3/24}", "lan: {lan0: 10.30.0.2/24}", "is a VIP of two slices"},
		{"zone without a VIP", "lan: {lan0: 10.30.0.3/24}", "lan: {lan9: 10.30.0.3/24}", "ha.slices[1].lan.lan9: no such zone"},
		{"WAN VIP is the gateway", "wan: 203.0.113.4/29", "wan: 203.0.113.1/29", "same as wan.gateway"},
		{"WAN VIP outside the WAN network", "wan: 203.0.113.4/29", "wan: 198.51.100.4/29", "must be in 203.0.113.0/29"},
		{"ranges overlap", "ranges: {lan0: 10.30.0.150 - 10.30.0.199}", "ranges: {lan0: 10.30.0.140 - 10.30.0.199}", "ranges of slices a and b overlap"},
		{"range outside the zone's range", "ranges: {lan0: 10.30.0.150 - 10.30.0.199}", "ranges: {lan0: 10.30.0.150 - 10.30.0.220}", "is outside the zone's lan.dhcp.range"},
		{"range of a zone that is not there", "ranges: {lan0: 10.30.0.100 - 10.30.0.149}", "ranges: {lan7: 10.30.0.100 - 10.30.0.149}", "ha.slices[0].ranges.lan7: no such zone"},
		{"reservation that does not exist", "reservations: [10.30.0.160]", "reservations: [10.30.0.77]", "is not the address of a lan.dhcp.reservations entry"},
		{"reservation named twice", "reservations: [10.30.0.160]", "reservations: [10.30.0.20]", "named by slices a and b"},
		{"reservation in the other slice's range", "reservations: [10.30.0.20]\n    - name: b", "reservations: [10.30.0.20, 10.30.0.160]\n    - name: b", "but lies in the range of slice b"},
		{"vrid too high for the slices", "vrid: 20", "vrid: 255", "must be within 1-255"},
		{"shared WAN refused", "  vrid: 20\n", "  vrid: 20\n  wan: {shared: true}\n", "ha.wan.shared: not available with ha.mode: split"},
		{"IPv6 refused", "  mode: flat\n", "  mode: flat\n  ipv6: {prefix: \"2001:db8:1::/64\"}\n", "not supported with ha.mode: split yet"},
		{"shaping refused", "  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n  shaping: {up: 10mbit, down: 50mbit}\n", "wan.shaping: not supported with ha.mode: split yet"},
		{"bird WAN refused", "  mode: gateway\n", "  mode: bird\n", "ha.mode: split needs wan.mode gateway"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := splitDoc
			switch tc.name {
			case "valid":
			case "no WAN VIPs":
				text = strings.ReplaceAll(text, "      wan: 203.0.113.3/29\n", "")
				text = strings.ReplaceAll(text, "      wan: 203.0.113.4/29\n", "")
			default:
				if !strings.Contains(text, tc.old) {
					t.Fatalf("the base document has no %q", tc.old)
				}
				text = strings.Replace(text, tc.old, tc.new, 1)
			}
			got := hazErrs(t, text)
			switch {
			case tc.want == "" && got != "":
				t.Errorf("want no error, got:\n%s", got)
			case tc.want != "" && !strings.Contains(got, tc.want):
				t.Errorf("want an error containing %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// R-SPLIT-2. TestSplit_RSPLIT2_ExpandsToTheVIPForm: the desugared document names slice 0's VIPs as ha.vip.lan and ha.vip.wan and every other VIP as a secondary, and the
// document the caller holds is not changed.
func TestSplit_RSPLIT2_ExpandsToTheVIPForm(t *testing.T) {
	doc := mustParse(t, splitDoc)
	out, errs := ExpandSplit(doc)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	ha := get(out.(dict), "ha").(dict)
	vip := get(ha, "vip").(dict)
	if get(vip, "lan") != "10.30.0.2/24" || get(vip, "wan") != "203.0.113.3/29" {
		t.Errorf("vip = %v %v, want the first slice's", get(vip, "lan"), get(vip, "wan"))
	}
	sec, _ := get(vip, "secondary").([]any)
	if len(sec) != 2 || sec[0] != "10.30.0.3/24" || sec[1] != "203.0.113.4/29" {
		t.Errorf("secondary = %v, want the second slice's LAN and WAN VIP", sec)
	}
	if has(get(doc.(dict), "ha").(dict), "vip") {
		t.Error("ExpandSplit changed its input")
	}
}

func mustParse(t *testing.T, text string) any {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
