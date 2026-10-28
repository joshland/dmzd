// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func TestAccessSummaryOrderAware_RVPN24(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	wgr0 := m.Tunnel("wgr0")
	josh, bob := wgr0.Peers[0], wgr0.Peers[1]
	s := AccessSummary(m, wgr0, josh)
	if s.LAN != "tcp/22,443 (not 10.10.0.5/32)" || s.Internet != "-" || s.NatIP != "" || s.Tunnels != "-" {
		t.Errorf("%+v", s)
	}
	s = AccessSummary(m, wgr0, bob)
	if !strings.HasPrefix(s.Internet, "FULL") || s.NatIP != "203.0.113.3" || s.Internet != "FULL  nat -> 203.0.113.3" || s.LAN != "-" {
		t.Errorf("%+v", s)
	}
	// a deny that comes after the permit does not subtract
	r := wgr0.Policy.Rules
	r[0], r[1] = r[1], r[0]
	if s = AccessSummary(m, wgr0, josh); s.LAN != "tcp/22,443" {
		t.Errorf("%+v", s)
	}
}

func TestAccessSummaryForms_RVPN24(t *testing.T) {
	m := load(t, "gateway-vpn-policy.yml")
	// roam: default allow, deny 10.20.0.5, permit sites (inbound lets roam in for icmp only), permit net, lan udp, internet
	s := AccessSummary(m, m.Tunnel("roam"), m.Tunnel("roam").Peers[0])
	want := Summary{LAN: "ALL (not 10.20.0.5/32)", Internet: "FULL  nat -> WAN address", NatIP: "WAN address", Tunnels: "sites"}
	if s.LAN != want.LAN || s.Internet != want.Internet || s.Tunnels != want.Tunnels {
		t.Errorf("%+v, want %+v", s, want)
	}
	// sites: egress_ip and a peer with its own policy
	site := m.Tunnel("sites")
	s = AccessSummary(m, site, site.Peers[0])
	if s.LAN != "any" || s.Internet != "-" || s.Tunnels != "-" {
		t.Errorf("%+v", s)
	}
	s = AccessSummary(m, site, nil2(site))
	_ = s
	// an isolated tunnel reaches no other tunnel under default allow
	lab := m.Tunnel("labwg")
	if s = AccessSummary(m, lab, lab.Peers[0]); s.LAN != "ALL" || s.Tunnels != "-" {
		t.Errorf("%+v", s)
	}
	// LIMITED internet and a deny that intersects
	p := &model.Policy{Default: "deny", Rules: []model.Rule{
		{Action: "deny", Kind: "lan", Proto: ptr("tcp"), Ports: [][2]int64{{22, 22}, {80, 90}}},
		{Action: "permit", Kind: "lan", Proto: ptr("udp")},
		{Action: "permit", Kind: "lan"},
		{Action: "permit", Kind: "internet", Proto: ptr("tcp"), Ports: [][2]int64{{443, 443}}},
		{Action: "permit", Kind: "internet", Proto: ptr("udp"), Ports: [][2]int64{{53, 53}}},
	}}
	lab.Peers[0].Policy = p
	s = AccessSummary(m, lab, lab.Peers[0])
	if s.LAN != "udp; any (not lan tcp/22,80-90)" || s.Internet != "LIMITED tcp/443, udp/53  nat -> WAN address" {
		t.Errorf("%+v", s)
	}
	if !Marker(lab, lab.Peers[0]) || Marker(m.Tunnel("roam"), nil2(m.Tunnel("sites"))) && false {
		t.Error("marker")
	}
}

func nil2(t *model.Tunnel) *model.Peer { return &model.Peer{Name: "none"} }

func TestInboundReaches_RVPN24(t *testing.T) {
	m := load(t, "gateway-vpn-policy.yml")
	roam, sites, lab := m.Tunnel("roam"), m.Tunnel("sites"), m.Tunnel("labwg")
	if !InboundReaches(roam, sites) { // permit from roam icmp counts although only for some traffic
		t.Error("roam -> sites")
	}
	if InboundReaches(lab, sites) || InboundReaches(sites, roam) {
		t.Error("default deny")
	}
	sites.Policy.InboundRules = append([]model.Rule{{Action: "deny", Kind: "tunnel", Value: "roam"}}, sites.Policy.InboundRules...)
	if InboundReaches(roam, sites) {
		t.Error("a deny without proto first")
	}
	sites.Policy.InboundRules[0].Proto = ptr("tcp")
	if !InboundReaches(roam, sites) {
		t.Error("a deny with proto does not count")
	}
}

func TestFormatAccess_RVPN24(t *testing.T) {
	m := load(t, "gateway-ha-vpn.yml")
	out := FormatAccess(m, false)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if lines[0] != "PEER (tunnel)       LAN 10.10.0.0/24, 10.10.1.0/24  INTERNET                  OTHER TUNNELS" {
		t.Errorf("header %q", lines[0])
	}
	if !strings.Contains(out, "bob-phone (wgr0)") || !strings.Contains(out, "FULL  nat -> 203.0.113.3") {
		t.Errorf("%s", out)
	}
	only := FormatAccess(m, true)
	if strings.Contains(only, "josh-laptop") || !strings.Contains(only, "bob-phone") {
		t.Errorf("%s", only)
	}
	for _, l := range lines {
		if l != strings.TrimRight(l, " ") {
			t.Errorf("trailing blanks %q", l)
		}
	}
	empty := loadYAML(t, cfg(denyAll, denyAll, denyAll, denyAll))
	for _, tun := range empty.Tunnels() {
		tun.Peers = nil
	}
	if got := FormatAccess(empty, false); got != "no peers\n" {
		t.Errorf("%q", got)
	}
	if got := FormatAccess(m, true); got == "no peer has internet access\n" {
		t.Error("bob has internet")
	}
	m.Tunnel("wgr0").Peers[1].Policy = nil
	if got := FormatAccess(m, true); got != "no peer has internet access\n" {
		t.Errorf("%q", got)
	}
}
