// SPDX-License-Identifier: GPL-2.0-only

package golden

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// goldenFile reads one rendered file of an example's golden tree (path as on the box).
func goldenFile(t *testing.T, example, path string) string {
	t.Helper()
	name := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "__")
	b, err := os.ReadFile(filepath.Join(refDir(), "golden", example, name))
	if err != nil {
		t.Fatalf("%s: %v", example, err)
	}
	return string(b)
}

// The examples added on 2026-12-07 have goldens, and each golden shows the property its example exists for.
func TestGolden_NewExamples_ShowTheirProperty(t *testing.T) {
	for _, tc := range []struct {
		name    string // the requirement the example proves
		example string
		path    string
		want    []string // substrings that must be present
		not     []string // substrings that must be absent
	}{
		// R-IPSEC-10: IKE, NAT-T and ESP only from the configured peer, on the tunnel's local address.
		{"RIPSEC10_PeerOnly", "gateway-ipsec", "/etc/dmz/nftables.nft",
			[]string{`ip saddr 198.51.100.7 ip daddr 203.0.113.2 udp dport { 500, 4500 } accept`, `ip saddr 198.51.100.7 ip daddr 203.0.113.2 meta l4proto esp accept`},
			[]string{`iifname "wan0" ip daddr 203.0.113.2 udp dport { 500, 4500 }`}}, // never without the peer's source
		// R-IPSEC-5: one connection per tunnel, bound to its XFRM interface by if_id.
		{"RIPSEC5_IfID", "gateway-ipsec", "/etc/swanctl/swanctl.conf",
			[]string{"if_id_in = ", "if_id_out = ", "remote_addrs = 198.51.100.7"}, nil},
		// R-IPSEC-11: the rendered secrets file names the secret file and never holds the secret.
		{"RIPSEC11_NoSecretText", "gateway-ipsec", "/etc/swanctl/conf.d/dmzd-secrets.conf",
			[]string{"@@SECRET:/etc/dmz/ipsec/hq.psk@@"}, nil},
		// R-IPSEC-15: on a VIP pair the role change starts and stops strongswan.
		{"RIPSEC15_NotifyDrivesStrongswan", "gateway-ipsec-ha", "/usr/lib/dmz/ha/notify.sh",
			[]string{"strongswan"}, nil},
		// R-IPSEC-8, R-IPSEC-14: on a shared-WAN pair the local address is the WAN lease held by the WAN holder, so charon is not told
		// one and the identity is given instead.
		{"RIPSEC14_SharedWanLocal", "gateway-ipsec-shared-wan", "/etc/swanctl/swanctl.conf",
			[]string{"# local: wan;", "id = fw.example.net"}, []string{"local_addrs"}},
		// R-SPLIT-2 (via R-SPLIT-3): each node is the higher priority for its own slice, no preemption.
		{"RSPLIT3_PrimaryOwnsA", "gateway-split-ha", "/etc/keepalived/keepalived.conf",
			[]string{"vrrp_instance DMZ_A {", "vrrp_instance DMZ_B {", "nopreempt"}, nil},
		{"RSPLIT3_SecondaryOwnsB", "gateway-split-ha-secondary", "/etc/keepalived/keepalived.conf",
			[]string{"vrrp_instance DMZ_A {", "vrrp_instance DMZ_B {", "nopreempt"}, nil},
		// Kea: each slice's range gets its slice's LAN VIP as router.
		{"RSPLIT_KeaRouterPerSlice", "gateway-split-ha", "/etc/kea/kea-dhcp4.conf",
			[]string{`"data": "10.30.0.2"`, `"data": "10.30.0.3"`}, nil},
		// Per-slice SNAT to the slice's WAN VIP.
		{"RSPLIT_SnatPerSlice", "gateway-split-ha", "/etc/dmz/nftables.nft",
			[]string{`snat ip to 203.0.113.3 comment "lan -> wan, slice a"`, `snat ip to 203.0.113.4 comment "lan -> wan, slice b"`}, nil},
		// R-LINK-14: LLDP on the physical ports (a spare ethernet link, a bridge port, the bond members).
		{"RLINK14_SparePort", "gateway-lldp", "/etc/systemd/network/10-dmz-link-eth-a.network", []string{"\nLLDP=yes\n"}, []string{"EmitLLDP"}},
		{"RLINK14_BridgePort", "gateway-lldp", "/etc/systemd/network/10-dmz-link-eth-x.network", []string{"\nLLDP=yes\n"}, []string{"EmitLLDP"}},
		{"RLINK14_BondMember", "gateway-lldp", "/etc/systemd/network/10-dmz-member-bond0-0.network", []string{"\nLLDP=yes\n"}, []string{"EmitLLDP"}},
		// R-LINK-14: never on a virtual device.
		{"RLINK14_NotOnTheBridge", "gateway-lldp", "/etc/systemd/network/10-dmz-link-br0.network", nil, []string{"LLDP"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txt := goldenFile(t, tc.example, tc.path)
			for _, w := range tc.want {
				if !strings.Contains(txt, w) {
					t.Errorf("%s %s: missing %q", tc.example, tc.path, w)
				}
			}
			for _, n := range tc.not {
				if n != "" && strings.Contains(txt, n) {
					t.Errorf("%s %s: must not contain %q", tc.example, tc.path, n)
				}
			}
		})
	}
}

// R-SPLIT-3: the two nodes' priorities are mirrored, so each node is MASTER for its own slice only.
func TestGolden_RSPLIT3_PrioritiesAreMirrored(t *testing.T) {
	prio := regexp.MustCompile(`(?s)vrrp_instance (DMZ_[AB]) \{.*?priority (\d+)`)
	get := func(example string) map[string]string {
		out := map[string]string{}
		for _, m := range prio.FindAllStringSubmatch(goldenFile(t, example, "/etc/keepalived/keepalived.conf"), -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	a, b := get("gateway-split-ha"), get("gateway-split-ha-secondary")
	if a["DMZ_A"] != "150" || a["DMZ_B"] != "100" || b["DMZ_A"] != "100" || b["DMZ_B"] != "150" {
		t.Errorf("priorities: primary %v, secondary %v; want A 150/100 and B 100/150", a, b)
	}
}
