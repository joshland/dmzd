// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestAdvertisePeer_RDNSN6: dns.advertise_peer is schema v2, a boolean, and needs ha, the DNS service and the peer's LAN address.
func TestAdvertisePeer_RDNSN6(t *testing.T) {
	b, err := testutil.ReadExample("../../examples/vip-ha/node-a.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	rep := func(old, nw string) func(string) string {
		return func(s string) string {
			if !strings.Contains(s, old) {
				t.Fatalf("%q not in the example", old)
			}
			return strings.Replace(s, old, nw, 1)
		}
	}
	cases := []struct {
		name string
		edit func(string) string
		want string // "" = valid
	}{
		{"valid", func(s string) string { return s }, ""},
		{"v1 refuses", rep("schema_version: 2", "schema_version: 1"), "lan.dns.advertise_peer: needs schema_version: 2 (R-DNSN-6)"},
		{"not a boolean", rep("advertise_peer: true", "advertise_peer: yes please"), "lan.dns.advertise_peer: must be true or false"},
		{"false needs nothing", func(s string) string {
			return strings.Replace(strings.Replace(s, "advertise_peer: true", "advertise_peer: false", 1), "  peer_lan: 10.20.0.3", "", 1)
		}, ""},
		{"needs peer_lan", rep("  peer_lan: 10.20.0.3", ""), "lan.dns.advertise_peer: needs ha.peer_lan"},
		{"peer_lan outside the LAN", rep("peer_lan: 10.20.0.3", "peer_lan: 10.99.0.3"), "ha.peer_lan: 10.99.0.3 is outside the LAN 10.20.0.0/24"},
		{"peer_lan is this node", rep("peer_lan: 10.20.0.3", "peer_lan: 10.20.0.2"), "ha.peer_lan: same as this node's lan.address"},
		{"peer_lan is the VIP", rep("peer_lan: 10.20.0.3", "peer_lan: 10.20.0.1"), "ha.peer_lan: same as ha.vip.lan"},
		{"needs dns", rep("dns: {enabled: true, advertise_peer: true}", "dns: {enabled: false, advertise_peer: true}"), "lan.dns.advertise_peer: needs lan.dns.enabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(c.edit(base)))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// A v2 peer_lan without the shared WAN and without advertise_peer is still only valid with the checks above (R-DNSN-6); in v1 it stays refused.
func TestPeerLanV1StillNeedsShared(t *testing.T) {
	b, _ := testutil.ReadExample("../../examples/vip-ha/node-a.yml")
	s := strings.Replace(strings.Replace(string(b), "schema_version: 2", "schema_version: 1", 1), ", advertise_peer: true", "", 1)
	doc, _ := config.Parse([]byte(s))
	if errs := strings.Join(Validate(doc), "\n"); !strings.Contains(errs, "ha.peer_lan: only with ha.wan.shared: true") {
		t.Errorf("errors:\n%s", errs)
	}
}
