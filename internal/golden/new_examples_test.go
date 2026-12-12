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
		// R-SPLIT-2 (via R-SPLIT-3), R-SPLIT-11: the guard elects both slices, preempting by default after the hold-down (R-SPLIT-5, Q-HA-48), and keepalived is not rendered.
		{"RSPLIT3_PrimaryOwnsA", "gateway-split-ha", "/etc/dmz/ha-guard.json",
			[]string{`"mode": "split"`, `"name": "a"`, `"name": "b"`, `"preempt": true`}, nil},
		{"RSPLIT3_SecondaryOwnsB", "gateway-split-ha-secondary", "/etc/dmz/ha-guard.json",
			[]string{`"mode": "split"`, `"name": "a"`, `"name": "b"`, `"preempt": true`}, nil},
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

// R-SPLIT-3, R-SPLIT-11: the two nodes name the same slices with the same owners and opposite roles, so each node elects its own slice at 150 and
// the peer's at 100 (the priorities themselves: TestSplitConfig_RSPLIT11_OneElectionPerSliceOverTheLinkLocalPaths); neither renders keepalived.
func TestGolden_RSPLIT3_PrioritiesAreMirrored(t *testing.T) {
	owner := regexp.MustCompile(`"name": "([ab])",\s*"owner": "(\w+)"`)
	role := regexp.MustCompile(`"role": "(\w+)"`)
	get := func(example string) (string, map[string]string) {
		g := goldenFile(t, example, "/etc/dmz/ha-guard.json")
		out := map[string]string{}
		for _, m := range owner.FindAllStringSubmatch(g, -1) {
			out[m[1]] = m[2]
		}
		r := ""
		if m := role.FindStringSubmatch(g); m != nil {
			r = m[1]
		}
		if _, err := os.Stat(filepath.Join("..", "..", "reference", "golden", example, "etc__keepalived__keepalived.conf")); err == nil {
			t.Errorf("%s renders keepalived.conf", example)
		}
		return r, out
	}
	ra, a := get("gateway-split-ha")
	rb, b := get("gateway-split-ha-secondary")
	if ra != "primary" || rb != "secondary" || a["a"] != "primary" || a["b"] != "secondary" || b["a"] != "primary" || b["b"] != "secondary" {
		t.Errorf("roles %s/%s, owners primary %v, secondary %v", ra, rb, a, b)
	}
}
