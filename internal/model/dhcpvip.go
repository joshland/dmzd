// SPDX-License-Identifier: GPL-2.0-only

package model

import "net/netip"

// DhcpVip is one LAN VIP of an HA pair on a zone Kea serves (R-DHCP-15): DHCP sent to it by unicast reaches the node that holds it and Kea never answers
// (R-DHCP-10, Q-DHCP-4), so the firewall counts it and the alert names the addresses a relay should use instead.
type DhcpVip struct {
	Zone string     // the zone's name
	Dev  string     // the zone's interface
	VIP  netip.Addr // the shared address
	Own  netip.Addr // this node's own address in the VIP's network
	Peer netip.Addr // the peer's own address there when the document names it (ha.peer_lan, the first zone's primary network); invalid otherwise
}

// DhcpVips lists the LAN VIPs of the zones Kea serves, zone by zone in file order, each zone's VIPs in the order keepalived carries them (R-HA-19): the first
// zone's ha.vip.lan, the secondary VIPs in the zone's networks, then ha.vip.zones of the zone. Nil without HA or without a served zone.
func (m *Model) DhcpVips() []DhcpVip {
	if m.Ha == nil || len(m.Lans) == 0 {
		return nil
	}
	ha := m.Ha
	peer := ha.PeerLanAddr
	if !peer.IsValid() && ha.Shared != nil {
		peer = ha.Shared.PeerLan
	}
	// owner is the zone a secondary VIP is placed on: the first zone whose networks contain it (keepalived's placement, R-HA-19).
	owner := func(a netip.Addr) *Lan {
		for _, l := range m.Lans {
			for _, n := range l.Networks() {
				if n.Contains(a) {
					return l
				}
			}
		}
		return nil
	}
	var out []DhcpVip
	for _, l := range m.DhcpLans() {
		var vips []Iface
		if l == m.Lan0() {
			vips = append(vips, ha.VipLan)
		}
		for _, v := range ha.VipSecondary {
			if owner(v.Addr) == l {
				vips = append(vips, v)
			}
		}
		if l != m.Lan0() {
			vips = append(vips, ha.VipZones[l.Name]...)
		}
		for _, v := range vips {
			if !v.Addr.IsValid() {
				continue
			}
			d := DhcpVip{Zone: l.Zone, Dev: l.Name, VIP: v.Addr}
			if l.Addr != nil && l.Addr.Net.Contains(v.Addr) {
				d.Own = l.Addr.Addr
				if l == m.Lan0() && peer.IsValid() && l.Addr.Net.Contains(peer) {
					d.Peer = peer
				}
			} else {
				for _, s := range l.Secondary {
					if s.Net.Contains(v.Addr) {
						d.Own = s.Addr
						break
					}
				}
			}
			out = append(out, d)
		}
	}
	return out
}
