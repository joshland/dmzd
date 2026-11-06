// SPDX-License-Identifier: GPL-2.0-only

package diagram

import (
	"fmt"
	"strconv"
	"strings"
)

// cards are the four fact sheets beside the diagram. Each has at least one item; "none" stands for an empty section.
func (b *builder) cards() []Card {
	return []Card{
		{Dot: "cyan", Title: "Addressing", Items: or(b.addressing())},
		{Dot: "rose", Title: "Firewall policy", Items: or(b.policy())},
		{Dot: "emerald", Title: "Services", Items: or(b.services())},
		{Dot: "violet", Title: "Routing", Items: or(b.routingFacts())},
	}
}

func or(items []string) []string {
	if len(items) == 0 {
		return []string{"none"}
	}
	return items
}

func list(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func (b *builder) addressing() []string {
	m := b.m
	var out []string
	w := m.Wan
	switch {
	case w.Addr != nil:
		out = append(out, "WAN "+w.Addr.String())
	case w.DHCP:
		out = append(out, "WAN DHCP")
	}
	if w.Gateway != nil {
		out = append(out, "WAN gateway "+w.Gateway.String())
	}
	if len(w.Secondary) > 0 {
		out = append(out, fmt.Sprintf("WAN secondary addresses: %d", len(w.Secondary)))
	}
	for _, l := range m.Lans {
		out = append(out, fmt.Sprintf("%s %s, router %s", l.Zone, l.Addr.Net, l.ServiceIP()))
	}
	if m.Ha != nil {
		if m.Ha.VipWan != nil {
			out = append(out, "HA VIP WAN "+m.Ha.VipWan.String())
		}
		out = append(out, "HA VIP LAN "+m.Ha.VipLan.String())
	}
	if w.IPv6 != nil {
		out = append(out, "WAN IPv6 "+w.IPv6.Mode)
	}
	for _, l := range m.Lans {
		if l.IPv6 != nil {
			out = append(out, fmt.Sprintf("%s IPv6 %s", l.Zone, l.IPv6.Prefix))
		}
	}
	if m.PD != nil {
		out = append(out, "LAN IPv6 by prefix delegation")
	}
	return out
}

func (b *builder) policy() []string {
	m := b.m
	fw := m.Firewall
	lanToWan := "deny"
	if fw.LanToWan {
		lanToWan = "allow"
	}
	out := []string{"LAN to WAN: " + lanToWan}
	out = append(out, "WAN to local: "+list(fw.WanToLocal), "LAN to local: "+list(fw.LanToLocal))
	out = append(out, fmt.Sprintf("inbound pinholes: %d", len(fw.Inbound)))
	if len(fw.Zones) > 0 {
		out = append(out, fmt.Sprintf("zone rules: %d", len(fw.Zones)))
	}
	if fw.BetweenZones != "" {
		out = append(out, "between zones: "+fw.BetweenZones)
	}
	for _, t := range m.Tunnels() {
		s := "tunnel " + t.Name + ": default " + t.Policy.Default
		if t.Isolated {
			s += " (isolated)"
		}
		out = append(out, s)
	}
	return out
}

func (b *builder) services() []string {
	m := b.m
	var out []string
	for _, l := range m.Lans {
		out = append(out, l.Zone+": "+dhcpText(l))
	}
	for _, l := range m.Lans {
		dns := "off"
		if l.Dns.Enabled {
			dns = "on"
		}
		out = append(out, l.Zone+": DNS "+dns)
	}
	if m.DnsConf.Mode != "" {
		out = append(out, fmt.Sprintf("DNS mode %s, %d forwarder(s)", m.DnsConf.Mode, len(m.DnsConf.Servers)))
	}
	if n := len(m.Firewall.PortForwards); n > 0 {
		out = append(out, fmt.Sprintf("port forwards: %d", n))
	}
	if n := len(m.Firewall.Snat); n > 0 {
		out = append(out, fmt.Sprintf("SNAT pins: %d", n))
	}
	if n := len(m.Tunnels()); n > 0 {
		peers := 0
		for _, t := range m.Tunnels() {
			peers += len(t.Peers)
		}
		out = append(out, fmt.Sprintf("WireGuard: %d tunnel(s), %d peer(s)", n, peers))
	}
	if t := m.Wan.IPv6; t != nil && t.Tunnel != nil {
		out = append(out, "6in4 broker "+t.Tunnel.Type+" "+t.Tunnel.Server.String())
	}
	if m.Ha != nil {
		preempt := "off"
		if m.Ha.Preempt {
			preempt = "on"
		}
		out = append(out, fmt.Sprintf("HA %s, preempt %s, vrid %d", m.Ha.Role, preempt, m.Ha.Vrid))
	}
	return out
}

func (b *builder) routingFacts() []string {
	m := b.m
	var out []string
	if n := len(m.Routes); n > 0 {
		out = append(out, fmt.Sprintf("static routes: %d", n))
	}
	if r := m.Routing; r != nil {
		out = append(out, "router-id "+r.RouterID.String())
		if r.ExportRoutes {
			out = append(out, "static routes exported to BIRD")
		}
		if o := r.OSPF; o != nil {
			var areas []string
			for _, a := range o.Areas {
				areas = append(areas, a.ID)
			}
			out = append(out, fmt.Sprintf("OSPF v%d, areas %s", o.Version, list(areas)))
		}
		if n := len(r.Filters); n > 0 {
			var names []string
			for _, f := range r.Filters {
				names = append(names, f.Name)
			}
			out = append(out, fmt.Sprintf("filters: %s", strings.Join(names, ", ")))
		}
	}
	if m.Bird != nil {
		s := "BIRD router-id " + m.Bird.RouterID.String()
		if m.Bird.LocalASN != nil {
			s += ", AS " + strconv.FormatInt(*m.Bird.LocalASN, 10)
		}
		out = append(out, s)
	}
	return out
}
