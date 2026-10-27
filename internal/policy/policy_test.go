// SPDX-License-Identifier: GPL-2.0-only

package policy

import (
	"net/netip"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func str(s string) *string { return &s }

func TestSteps_RVPN17(t *testing.T) {
	p := &model.Policy{
		Default: "allow",
		Rules:   []model.Rule{{Action: "deny", Kind: "lan", Proto: str("tcp"), Ports: [][2]int64{{22, 22}, {80, 90}}}},
	}
	got := OutboundSteps(p)
	want := []string{"deny lan tcp/22,80-90", "default allow (internal destinations only)", "default deny"}
	if len(got) != len(want) {
		t.Fatalf("%d steps, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Label != w {
			t.Errorf("step %d: %q, want %q", i, got[i].Label, w)
		}
	}
	if !got[1].Default || !got[1].InternalOnly || got[2].InternalOnly {
		t.Errorf("default flags wrong: %+v", got)
	}
	in := InboundSteps(&model.Policy{InboundDefault: "allow"})
	if len(in) != 1 || in[0].Action != "permit" || in[0].Label != "default allow" {
		t.Errorf("inbound: %+v", in)
	}
	in = InboundSteps(&model.Policy{})
	if in[0].Action != "deny" || in[0].Label != "default deny" {
		t.Errorf("inbound deny: %+v", in)
	}
}

func TestEvaluate_RVPN19to22(t *testing.T) {
	lan := &model.Lan{}
	lan.Name = "lan0"
	lan.Addr = &model.Iface{Addr: netip.MustParseAddr("192.168.1.1"), Net: netip.MustParsePrefix("192.168.1.0/24")}
	peer := &model.Peer{Name: "p", IP: ptr(netip.MustParseAddr("10.9.0.2"))}
	tun := &model.Tunnel{Name: "wg0", Namespace: "ns", Peers: []*model.Peer{peer},
		Addr: model.Iface{Addr: netip.MustParseAddr("10.9.0.1"), Net: netip.MustParsePrefix("10.9.0.0/24")},
		Policy: model.Policy{Rules: []model.Rule{
			{Action: "permit", Kind: "lan", Proto: str("tcp"), Ports: [][2]int64{{443, 443}}},
			{Action: "permit", Kind: "internet"},
		}}}
	m := &model.Model{Wan: &model.Wan{}, Lans: []*model.Lan{lan},
		Namespaces: []*model.Namespace{{Name: "ns", Tunnels: []*model.Tunnel{tun}}}}
	m.Wan.Name = "eth0"
	for _, c := range []struct {
		dst   string
		port  int64
		class string
		allow bool
	}{
		{"192.168.1.5", 443, "lan", true},
		{"192.168.1.5", 22, "lan", false},
		{"8.8.8.8", 53, "internet", true},
		{"10.5.5.5", 53, "internet", false}, // R-VPN-19: private space is not "internet"
	} {
		d := Evaluate(m, tun, peer, netip.MustParseAddr(c.dst), "tcp", c.port)
		if d.DstClass != c.class || d.Allowed != c.allow {
			t.Errorf("%s:%d -> %s allowed=%v, want %s %v", c.dst, c.port, d.DstClass, d.Allowed, c.class, c.allow)
		}
	}
	if d := Evaluate(m, tun, peer, netip.MustParseAddr("8.8.8.8"), "tcp", 1); d.NAT != "masquerade -> WAN address" {
		t.Errorf("nat %q", d.NAT)
	}
}

func ptr[T any](v T) *T { return &v }
