// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"errors"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// R-IPSEC-17. TestIPsec_RIPSEC17_TunnelFamily: an IPsec tunnel is in the family dmz_vpn_tunnel_* with kind "ipsec" and the connection name as the peer: up with the
// bytes and packets in and out and the child SA's age; a rekey is a new child SA id (the first sight counts none); a tunnel charon does not list, or a charon that
// does not answer, is down and has no counters.
func TestIPsec_RIPSEC17_TunnelFamily(t *testing.T) {
	child := vici.Child{Name: "hq", UniqueID: "5", State: "INSTALLED", BytesIn: 1000, BytesOut: 2000, PacketsIn: 10, PacketsOut: 20, InstallSeconds: 100}
	sas := []vici.SA{{Connection: "hq", State: "ESTABLISHED", Children: []vici.Child{child}}}
	var err error
	src := &Source{Run: &apply.FakeRunner{}, Root: t.TempDir(), Now: func() time.Time { return time.Unix(1700000000, 0) },
		IPsec: func() []IPsecTunnel { return []IPsecTunnel{{"hq", "ipsec"}, {"cloud", "cloud"}} },
		SAs:   func() ([]vici.SA, error) { return sas, err }}
	k := []string{"tunnel", "hq", "kind", "ipsec", "peer", "hq", "namespace", "ipsec"}
	sn := src.Collect(context.Background())
	for _, tc := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_vpn_tunnel_up", k, 1},
		{"dmz_vpn_tunnel_bytes_total", append(append([]string{}, k...), "direction", "in"), 1000},
		{"dmz_vpn_tunnel_bytes_total", append(append([]string{}, k...), "direction", "out"), 2000},
		{"dmz_vpn_tunnel_packets_total", append(append([]string{}, k...), "direction", "out"), 20},
		{"dmz_vpn_tunnel_sa_age_seconds", k, 100},
		{"dmz_vpn_tunnel_rekeys_total", k, 0},
		{"dmz_vpn_tunnel_up", []string{"tunnel", "cloud", "kind", "ipsec"}, 0},
	} {
		if v, ok := sn.Get(tc.name, tc.kv...); !ok || v != tc.want {
			t.Errorf("%s %v = %v (found %v), want %v", tc.name, tc.kv, v, ok, tc.want)
		}
	}
	if _, ok := sn.Get("dmz_vpn_tunnel_bytes_total", "tunnel", "cloud"); ok {
		t.Errorf("a down tunnel has counters")
	}
	child.UniqueID = "6" // a rekey: the child SA was replaced
	sas[0].Children = []vici.Child{child}
	if v, _ := src.Collect(context.Background()).Get("dmz_vpn_tunnel_rekeys_total", k...); v != 1 {
		t.Errorf("rekeys after a new child SA: %v", v)
	}
	err = errors.New("no socket")
	sn = src.Collect(context.Background())
	if v, ok := sn.Get("dmz_vpn_tunnel_up", k...); !ok || v != 0 {
		t.Errorf("up with charon unreachable: %v %v", v, ok)
	}
	// no IPsec tunnel configured: nothing is exported
	none := &Source{Run: &apply.FakeRunner{}, Root: t.TempDir(), Now: src.Now}
	if _, ok := none.Collect(context.Background()).Get("dmz_vpn_tunnel_up", "kind", "ipsec"); ok {
		t.Errorf("ipsec samples without a tunnel")
	}
}
