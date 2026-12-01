// SPDX-License-Identifier: GPL-2.0-only

package model

import "net/netip"

// ZonesToWan lists the interfaces of the zones whose effective `to_wan` is allow (the zone's own value, else firewall.lan_to_wan), in zone order: the
// `lan -> wan` forward rule (R-FW-23) and, when there is at least one, the `lan -> wan` NAT rule of R-NAT-3.
func (m *Model) ZonesToWan() []string {
	var out []string
	for _, l := range m.Lans {
		on := m.Firewall.LanToWan
		if l.ToWan != nil {
			on = *l.ToWan
		}
		if on {
			out = append(out, l.Name)
		}
	}
	return out
}

// LanNatNets are the networks the `lan -> wan` NAT rule of R-NAT-3 translates on the way out of the WAN: the IPv4 client networks of every zone, the
// `lan_nets` set (R-NAT-7). Nil when no zone may reach the WAN, so no such rule exists. A packet from one of them that still has its source after NAT is
// a leak (R-NAT-8), and a conntrack entry from one of them that leaves the WAN without a source NAT binding is what the self-heal deletes (R-NAT-9).
func (m *Model) LanNatNets() []netip.Prefix {
	if len(m.ZonesToWan()) == 0 {
		return nil
	}
	return Nets4(m.AllClientNets())
}
