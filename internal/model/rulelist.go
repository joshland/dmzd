// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// One list per interface (R-FW-57, Q-FW-21 A): what the ruleset does with a packet that enters on an interface, in the order it is decided: the
// fixed rules, the user rules, the presets that today's keys stand for, the default. The CLI, the UI and the API show the same rows.

// IfaceList is one interface's list.
type IfaceList struct {
	Iface string    `json:"interface"`
	Kind  string    `json:"kind"`           // wan, zone, uplink, interface, loopback (Q-NET-12), vpn (R-FW-61)
	Zone  string    `json:"zone,omitempty"` // a zone's name (lan.zone, else its interface), as the page names it (Q-WEB-20 point 1)
	Nets  []string  `json:"networks"`
	Rows  []ListRow `json:"rows"`
}

// ListRow is one row. Num is the place among the rules and presets (0 for a fixed row and the default); Counter names a user rule's named counter.
type ListRow struct {
	Num      int    `json:"num"`
	Action   string `json:"action"`
	Proto    string `json:"proto"`
	From     string `json:"from"`
	To       string `json:"to"`
	Ports    string `json:"ports"`
	Origin   string `json:"origin"`
	ID       string `json:"id,omitempty"` // a user rule's id, as POST /v1/firewall/edit names it (R-FW-60)
	Counter  string `json:"counter,omitempty"`
	Hits     *int64 `json:"hits,omitempty"` // the named counter's packets, set by a reader of the loaded ruleset (`fw rules`); nil otherwise
	Disabled bool   `json:"disabled,omitempty"`
}

// serviceRow is what a to_local service accepts (R-FW-18, R-API-8).
var serviceRow = map[string][2]string{"ssh": {"tcp", "22"}, "dhcp": {"udp", "67"}, "dns": {"tcp/udp", "53"}, "icmp": {"icmp", "-"}, "api": {"tcp", "8443"}}

// RuleLists are the lists of every interface a rule may name, in the order WAN, zones, uplinks, plain interfaces, VPN zones (R-FW-57, R-FW-61).
func (m *Model) RuleLists() []IfaceList {
	var out []IfaceList
	nets := func(name string) []string {
		var s []string
		for _, n := range m.IfaceNets(name) {
			s = append(s, n.String())
		}
		return s
	}
	wan := IfaceList{Iface: m.Wan.Name, Kind: "wan", Nets: nets(m.Wan.Name)}
	if m.Wan.DHCP {
		wan.Nets = []string{"dhcp"}
	}
	out = append(out, wan)
	for _, l := range m.Lans {
		zone := l.Zone
		if zone == "" {
			zone = l.Name
		}
		out = append(out, IfaceList{Iface: l.Name, Kind: "zone", Zone: zone, Nets: nets(l.Name)})
	}
	for _, u := range m.Uplinks {
		il := IfaceList{Iface: u.Name, Kind: "uplink", Nets: nets(u.Name)}
		if u.DHCP {
			il.Nets = []string{"dhcp"}
		}
		out = append(out, il)
	}
	for _, it := range m.Interfaces {
		kind := "interface"
		if it.Dummy { // Q-NET-12: the box's own address; nothing arrives on it, so it has no rows (filled below as an empty list)
			kind = "loopback"
		}
		out = append(out, IfaceList{Iface: it.Name, Kind: kind, Nets: nets(it.Name)})
	}
	for _, ns := range m.Namespaces {
		if !m.isDevice(ns.Name) {
			out = append(out, IfaceList{Iface: ns.Name, Kind: "vpn", Zone: ns.Name, Nets: nets(ns.Name)})
		}
	}
	for i := range out {
		if out[i].Kind == "loopback" {
			out[i].Rows = []ListRow{}
			continue
		}
		out[i].Rows = m.ruleRows(&out[i])
	}
	return out
}

func (m *Model) ruleRows(il *IfaceList) []ListRow {
	fixed := func(what string) ListRow {
		return ListRow{Action: "-", Proto: "-", From: "-", To: "-", Ports: "-", Origin: "fixed: " + what}
	}
	rows := []ListRow{fixed("invalid dropped, established and related accepted, ICMPv6 errors, flood limits")}
	lan := m.zoneByIface(il.Iface)
	if lan != nil && lan.Mode != "bird" {
		rows = append(rows, fixed("anti-spoof: sources outside "+strings.Join(il.Nets, ", ")+" dropped"))
	}
	if il.Kind == "vpn" {
		rows = append(rows, fixed("only the zone's sources ("+strings.Join(il.Nets, ", ")+"); others dropped"))
	}
	enabled := slices.ContainsFunc(m.Firewall.Rules, func(r FwRule) bool { return r.Enabled })
	if lan != nil && enabled && !m.Firewall.AllowLockout {
		svc := m.toLocal(lan)
		if slices.Contains(svc, "ssh") {
			rows = append(rows, ListRow{Action: "pass", Proto: "tcp", From: "any", To: "self", Ports: "22", Origin: "fixed: lock-out guard (R-FW-56)"})
		}
		if slices.Contains(svc, "api") {
			rows = append(rows, ListRow{Action: "pass", Proto: "tcp", From: "any", To: "self", Ports: "8443", Origin: "fixed: lock-out guard (R-FW-56)"})
		}
	}
	n := 0
	add := func(r ListRow) {
		n++
		r.Num = n
		rows = append(rows, r)
	}
	for _, r := range m.Firewall.Rules {
		if !slices.Contains(r.Ifaces, il.Iface) {
			continue
		}
		origin := "rule " + r.Label()
		if r.Group != "" {
			origin += fmt.Sprintf(" (group %s: %s)", r.Group, strings.Join(r.Ifaces, ", "))
		}
		if r.Comment != "" {
			origin += ": " + r.Comment
		}
		ports := r.Ports.String()
		if !r.FromPorts.Empty() {
			ports = strings.TrimSpace(ports + " from " + r.FromPorts.String())
		}
		row := ListRow{Action: r.Action, Proto: r.Proto, From: r.From.String(), To: r.To.String(), Ports: orDash(ports), Origin: origin, ID: r.ID, Disabled: !r.Enabled}
		if r.Enabled {
			row.Counter = r.CounterName()
		}
		add(row)
	}
	switch il.Kind {
	case "zone":
		for _, s := range m.toLocal(lan) {
			if sr, ok := serviceRow[s]; ok {
				add(ListRow{Action: "pass", Proto: sr[0], From: "any", To: "self", Ports: sr[1], Origin: "preset lan_to_local: " + s})
			}
		}
		for _, lp := range m.Firewall.LocalPorts {
			if len(lp.Zones) == 0 || slices.Contains(lp.Zones, lan.Zone) {
				add(ListRow{Action: "pass", Proto: lp.Proto, From: prefixes(lp.From), To: "self", Ports: portSpan(lp.Port, lp.PortHi), Origin: "preset local_ports"})
			}
		}
		if m.ServesTime(lan) {
			add(ListRow{Action: "pass", Proto: "udp", From: "any", To: "self", Ports: "123", Origin: "preset time: ntp server"})
		}
		for _, z := range m.Firewall.Zones {
			if z.Src == lan.Zone {
				act := map[string]string{"allow": "pass", "deny": "block"}[z.Action]
				add(ListRow{Action: act, Proto: "any", From: "any", To: m.ifaceOfZone(z.Dst), Ports: "-", Origin: "preset zones: " + z.Src + " -> " + z.Dst})
			}
		}
		if len(m.Lans) > 1 {
			if m.Firewall.BetweenZones == "allow" {
				add(ListRow{Action: "pass", Proto: "any", From: "any", To: "every zone", Ports: "-", Origin: "preset between_zones: allow"})
			} else {
				add(ListRow{Action: "pass", Proto: "any", From: "any", To: il.Iface, Ports: "-", Origin: "preset between_zones: deny (only within the zone passes)"})
			}
		}
		if slices.Contains(m.ZonesToWan(), lan.Name) {
			add(ListRow{Action: "pass", Proto: "any", From: "any", To: "wan", Ports: "-", Origin: "preset lan_to_wan"})
		}
	case "vpn": // the namespace's own policy (R-VPN-16 to R-VPN-20) as preset rows, the peers' policies first (R-VPN-15)
		if ns := m.Namespace(il.Iface); ns != nil {
			for _, t := range ns.PolicyTunnels() {
				for _, p := range t.Peers {
					if p.Policy != nil {
						policyRows(add, t.Name+"/"+p.Name, p.Policy, prefixes(p.Networks()))
					}
				}
				policyRows(add, t.Name, &t.Policy, prefixes(t.Networks()))
			}
		}
	case "wan", "uplink":
		if il.Kind == "wan" {
			for _, s := range m.Firewall.WanToLocal {
				if sr, ok := serviceRow[s]; ok {
					add(ListRow{Action: "pass", Proto: sr[0], From: "any", To: "self", Ports: sr[1], Origin: "preset wan_to_local: " + s})
				}
			}
		}
		for _, pf := range m.Firewall.PortForwards {
			if pf.WanIP != nil && m.AddrIface(*pf.WanIP, m.Wan.Name) != il.Iface {
				continue
			}
			to := fmt.Sprintf("%s:%d", pf.To, pf.ToPort)
			if pf.PortHi != 0 {
				to = pf.To.String()
			}
			add(ListRow{Action: "pass", Proto: pf.Proto, From: prefixes(pf.From), To: to, Ports: portSpan(pf.Port, pf.PortHi), Origin: "preset port_forwards"})
		}
		for _, p := range m.Firewall.Publish {
			if m.AddrIface(p.WanIP, m.Wan.Name) == il.Iface {
				ps := make([]string, len(p.Ports))
				for i, x := range p.Ports {
					ps[i] = fmt.Sprint(x)
				}
				add(ListRow{Action: "pass", Proto: "tcp", From: "any", To: p.WanIP.String(), Ports: strings.Join(ps, ", "), Origin: "preset publish"})
			}
		}
		for _, ph := range m.Firewall.Inbound {
			ps := make([]string, len(ph.Ports))
			for i, x := range ph.Ports {
				ps[i] = portSpan(x[0], x[1])
			}
			add(ListRow{Action: "pass", Proto: ph.Proto, From: ph.Src, To: ph.To.String(), Ports: orDash(strings.Join(ps, ", ")), Origin: "preset inbound (ipv6 pinhole)"})
		}
	}
	return append(rows, ListRow{Action: "block", Proto: "any", From: "any", To: "any", Ports: "-", Origin: "default (drop_log)"})
}

// policyRows are a VPN policy's outbound rules and its default as preset rows of its zone's list (R-FW-61).
func policyRows(add func(ListRow), unit string, p *Policy, from string) {
	if from == "" {
		from = "any"
	}
	for _, r := range p.Rules {
		w := strings.Fields(r.Describe())
		act := map[string]string{"permit": "pass", "deny": "block"}[r.Action]
		proto, ports := "any", "-"
		if r.Proto != nil {
			proto = *r.Proto
		}
		if len(r.Ports) > 0 {
			ps := make([]string, len(r.Ports))
			for i, x := range r.Ports {
				ps[i] = portSpan(x[0], x[1])
			}
			ports = strings.Join(ps, ", ")
		}
		to := "-"
		if len(w) > 1 {
			to = w[1]
		}
		add(ListRow{Action: act, Proto: proto, From: from, To: to, Ports: ports, Origin: "preset policy " + unit + ": " + r.Describe()})
	}
	if p.Default == "allow" {
		add(ListRow{Action: "pass", Proto: "any", From: from, To: "internal", Ports: "-", Origin: "preset policy " + unit + ": default allow (internal destinations only)"})
	} else {
		add(ListRow{Action: "block", Proto: "any", From: from, To: "any", Ports: "-", Origin: "preset policy " + unit + ": default deny"})
	}
}

func (m *Model) zoneByIface(name string) *Lan {
	for _, l := range m.Lans {
		if l.Name == name {
			return l
		}
	}
	return nil
}

func (m *Model) ifaceOfZone(zone string) string {
	if l := m.Zone(zone); l != nil {
		return l.Name
	}
	return zone
}

func (m *Model) toLocal(l *Lan) []string {
	if l != nil && l.ToLocal != nil {
		return l.ToLocal
	}
	return m.Firewall.LanToLocal
}

func prefixes(l []netip.Prefix) string {
	if len(l) == 0 {
		return "any"
	}
	s := make([]string, len(l))
	for i, p := range l {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func portSpan(lo, hi int64) string {
	if hi == 0 || hi == lo {
		return fmt.Sprint(lo)
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
