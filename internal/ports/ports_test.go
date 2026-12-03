// SPDX-License-Identifier: GPL-2.0-only

package ports

import (
	"net/netip"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func iface(s string) *model.Iface {
	p := netip.MustParsePrefix(s)
	return &model.Iface{Addr: p.Addr(), Net: p.Masked()}
}

// R-FW-44. TestList_RFW44_PerAddress: every opened port is listed on the address it is open on, with its target, sources and origin key.
func TestList_RFW44_PerAddress(t *testing.T) {
	wanIP := netip.MustParseAddr("203.0.113.9")
	m := &model.Model{
		Wan:  &model.Wan{Link: model.Link{Name: "wan0", Addr: iface("203.0.113.2/24")}},
		Lans: []*model.Lan{{Link: model.Link{Name: "lan0", Addr: iface("198.51.100.1/24")}, Zone: "lan"}},
		Firewall: model.Firewall{
			WanToLocal: []string{"icmp", "ssh", "api"},
			LanToLocal: []string{"ssh", "api", "dns"},
			LocalPorts: []model.LocalPort{{Proto: "tcp", Port: 9100, From: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}},
			PortForwards: []model.PortForward{
				{Proto: "tcp", Port: 443, To: netip.MustParseAddr("198.51.100.10"), ToPort: 8443},
				{Proto: "udp", Port: 5000, PortHi: 5002, To: netip.MustParseAddr("198.51.100.11"), ToPort: 5000, WanIP: &wanIP},
			},
		},
	}
	rows := List(m)
	has := func(addr, iface, proto, port, target, origin string) bool {
		for _, r := range rows {
			if r.Address == addr && r.Interface == iface && r.Proto == proto && r.Port == port && r.Target == target && strings.HasPrefix(r.Origin, origin) {
				return true
			}
		}
		return false
	}
	for _, c := range []struct{ addr, iface, proto, port, target, origin string }{
		{"203.0.113.2", "wan0", "tcp", "22", "local", "firewall.wan_to_local"},
		{"198.51.100.1", "lan0", "tcp", "8443", "local", "firewall.lan_to_local"},
		{"198.51.100.1", "lan0", "tcp", "9100", "local", "firewall.local_ports"},
		{"203.0.113.2", "wan0", "tcp", "443", "198.51.100.10:8443", "firewall.port_forwards"},
		{"203.0.113.9", "wan0", "udp", "5000-5002", "198.51.100.11:5000-5002", "firewall.port_forwards"},
	} {
		if !has(c.addr, c.iface, c.proto, c.port, c.target, c.origin) {
			t.Errorf("missing %+v in %+v", c, rows)
		}
	}
	// R-API-8: the api is never open from the WAN side.
	if has("203.0.113.2", "wan0", "tcp", "8443", "local", "firewall.wan_to_local") {
		t.Error("the api is listed on the WAN")
	}
	if got := Filter(rows, "203.0.113.9", ""); len(got) != 1 {
		t.Errorf("filter by address: %d rows", len(got))
	}
	if got := Filter(rows, "", "lan0"); len(got) == 0 || got[0].Interface != "lan0" {
		t.Errorf("filter by interface: %+v", got)
	}
}
