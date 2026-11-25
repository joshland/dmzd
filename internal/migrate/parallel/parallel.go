// SPDX-License-Identifier: GPL-2.0-only

// Package parallel is a migrated node beside the *Sense box in service (Q-MIG-5): the posture taken from the addresses (R-MIG-15), the address
// list of a node beside the export's (R-MIG-19), the proposed own addresses (R-MIG-15) and the parallel defaults (R-MIG-16).
//
// It reads documents as config.Parse loads them, so the converted export (opnsense.Convert) and a deployed or drafted gateway.yml are compared
// in the same terms. One implementation for `dmzctl migrate opnsense`, `dmzctl migrate check` and the webbs import.
package parallel

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Zone is one LAN zone, matched across documents by its network (the migrator names zones its own way, R-MIG-13).
type Zone struct {
	Name, Addr, Net, Range, Domain, V6, RA string
	DHCPOn                                 bool
	Res                                    []any
}

// Zones is every LAN zone with an IPv4 address, by network.
func Zones(doc any) map[string]Zone {
	out := map[string]Zone{}
	for _, l := range Lans(doc) {
		addr := Str(Get(l, "address"))
		n, ok := Network(addr)
		if !ok {
			continue
		}
		name := Str(Get(l, "name"))
		if name == "" {
			name = Str(Get(l, "link"))
		}
		z := Zone{Name: name, Addr: addr, Net: n.String(), Domain: Str(Get(l, "domain")), V6: Str(Get(l, "ipv6", "prefix")),
			DHCPOn: On(Get(l, "dhcp", "enabled"), true), Res: List(l, "dhcp", "reservations")}
		if z.DHCPOn {
			z.Range = CanonRange(Str(Get(l, "dhcp", "range")))
		}
		if r := Get(l, "ipv6", "ra"); r != nil {
			z.RA = Str(r)
		}
		out[z.Net] = z
	}
	return out
}

// Carried is every address a document puts on its box besides the zone and WAN addresses: the HA virtual addresses and the secondary
// addresses, each with where it is.
func Carried(doc any) map[string]string {
	out := map[string]string{}
	put := func(v any, where string) {
		if s := Host(Str(v)); IsAddr(s) {
			out[s] = where
		}
	}
	for _, k := range []string{"wan", "lan", "lan6"} {
		put(Get(doc, "ha", "vip", k), "ha.vip."+k)
	}
	for _, v := range List(doc, "ha", "vip", "secondary") {
		put(v, "ha.vip.secondary")
	}
	if m, ok := Get(doc, "ha", "vip", "zones").(*config.Map); ok {
		for _, k := range m.Keys() {
			v, _ := m.Get(k)
			put(v, fmt.Sprintf("ha.vip.zones.%v", k))
		}
	}
	for _, l := range Lans(doc) {
		for _, v := range List(l, "secondary") {
			put(v, "lan "+Str(Get(l, "name"))+" secondary")
		}
	}
	for _, v := range List(doc, "wan", "secondary") {
		put(v, "wan.secondary")
	}
	return out
}

// Addrs is every IPv4 address a document puts on its box, each with where it is: the zone addresses, a static WAN address and Carried. For the
// converted export that is the box in service.
func Addrs(doc any) map[string]string {
	out := map[string]string{}
	for _, z := range Zones(doc) {
		out[Host(z.Addr)] = "zone " + z.Name
	}
	if a := Host(Str(Get(doc, "wan", "address"))); IsAddr(a) { // not "dhcp"
		out[a] = "wan.address"
	}
	for a, w := range Carried(doc) {
		out[a] = w
	}
	return out
}

// Beside is the posture (Q-MIG-5 decision 1, R-MIG-15): node runs beside the box in service when a zone it shares with the export (the same
// network) holds none of the export's addresses in that network, neither as its zone address nor carried. own names those zones
// ("lan0 10.20.0.0/24 has 10.20.0.5, the export 10.20.0.1"). Otherwise the node replaces the box.
func Beside(exp, node any) (bool, []string) {
	old, held := Addrs(exp), Addrs(node)
	ez, nz := Zones(exp), Zones(node)
	var own []string
	for _, n := range SortedKeys(nz) {
		e, ok := ez[n]
		if !ok {
			continue
		}
		pfx, _ := netip.ParsePrefix(n)
		holds := false
		for a := range old {
			if ip, err := netip.ParseAddr(a); err == nil && pfx.Contains(ip) && held[a] != "" {
				holds = true
			}
		}
		if !holds {
			own = append(own, fmt.Sprintf("%s %s has %s, the export %s", nz[n].Name, n, Host(nz[n].Addr), Host(e.Addr)))
		}
	}
	return len(own) > 0, own
}

// Address is one address the node will hold, beside the export's at the same place (R-MIG-19).
type Address struct {
	Where    string // "zone lan0 10.20.0.0/24", "wan", "ha.vip.lan", "ha.interface"
	Sense    string // the export's address there; "" when the export has none
	Node     string // what the node's file writes; "" when it writes none (a CARP address left out)
	Proposed string // R-MIG-15: a free address that is not the export's (zones and a static WAN)
}

// Duplicate is an address the node holds that the box in service holds too.
func (a Address) Duplicate() bool {
	return a.Node != "" && a.Sense != "" && Host(a.Node) == Host(a.Sense)
}

// Addresses lists every place an address is in either document: the zones (matched by network), the WAN, the HA virtual addresses and the HA
// link; each with the export's address, the node's and, for a zone or a static WAN, the proposed own address of the export's document.
func Addresses(exp, node any) []Address {
	var out []Address
	prop := Propose(exp)
	ez, nz := Zones(exp), Zones(node)
	nets := map[string]bool{}
	for n := range ez {
		nets[n] = true
	}
	for n := range nz {
		nets[n] = true
	}
	for _, n := range SortedKeys(nets) {
		e, y := ez[n], nz[n]
		name := y.Name
		if name == "" {
			name = e.Name
		}
		out = append(out, Address{Where: "zone " + name + " " + n, Sense: e.Addr, Node: y.Addr, Proposed: prop[n]})
	}
	if e, y := Str(Get(exp, "wan", "address")), Str(Get(node, "wan", "address")); e != "" || y != "" {
		out = append(out, Address{Where: "wan", Sense: e, Node: y, Proposed: prop["wan"]})
	}
	for _, k := range []string{"wan", "lan", "lan6"} {
		if e, y := Str(Get(exp, "ha", "vip", k)), Str(Get(node, "ha", "vip", k)); e != "" || y != "" {
			out = append(out, Address{Where: "ha.vip." + k, Sense: e, Node: y})
		}
	}
	if y := Str(Get(node, "ha", "interface", "address")); y != "" {
		out = append(out, Address{Where: "ha.interface", Node: y})
	}
	return out
}

// Propose is R-MIG-15 for a document (the converted export): for every zone (by network) and a static WAN ("wan"), the next free host address
// above the document's own, not the network or broadcast address, not in a DHCP range, not a reservation, not an address written anywhere
// else in the document (a route's next hop, a BGP neighbour, a VIP, a secondary, the WAN gateway). An empty entry: nothing is free.
func Propose(doc any) map[string]string {
	used := map[netip.Addr]bool{}
	mark := func(s string) {
		if a, err := netip.ParseAddr(Host(s)); err == nil {
			used[a] = true
		}
	}
	for a := range Addrs(doc) {
		mark(a)
	}
	mark(Str(Get(doc, "wan", "gateway")))
	for _, r := range List(doc, "routes") {
		mark(Str(Get(r, "via")))
	}
	for _, n := range List(doc, "routing", "bgp", "neighbors") {
		mark(Str(Get(n, "address")))
	}
	for _, f := range List(doc, "firewall", "port_forwards") {
		mark(Str(Get(f, "to")))
	}
	var ranges [][2]netip.Addr
	for _, l := range Lans(doc) {
		for _, r := range List(l, "dhcp", "reservations") {
			mark(Str(Get(r, "ip")))
		}
		if lo, hi, ok := strings.Cut(Str(Get(l, "dhcp", "range")), "-"); ok {
			a, e1 := netip.ParseAddr(strings.TrimSpace(lo))
			b, e2 := netip.ParseAddr(strings.TrimSpace(hi))
			if e1 == nil && e2 == nil {
				ranges = append(ranges, [2]netip.Addr{a, b})
			}
		}
	}
	free := func(cidr string) string {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() || p.Bits() > 30 {
			return ""
		}
		net := p.Masked()
		last := lastAddr(net)
		taken := func(a netip.Addr) bool {
			if used[a] || a == net.Addr() || a == last {
				return true
			}
			for _, r := range ranges {
				if a.Compare(r[0]) >= 0 && a.Compare(r[1]) <= 0 {
					return true
				}
			}
			return false
		}
		// upwards from the document's own address, then from the bottom of the network
		for a := p.Addr().Next(); net.Contains(a); a = a.Next() {
			if !taken(a) {
				return netip.PrefixFrom(a, p.Bits()).String()
			}
		}
		for a := net.Addr().Next(); a != p.Addr(); a = a.Next() {
			if !taken(a) {
				return netip.PrefixFrom(a, p.Bits()).String()
			}
		}
		return ""
	}
	out := map[string]string{}
	for n, z := range Zones(doc) {
		out[n] = free(z.Addr)
	}
	if w := Str(Get(doc, "wan", "address")); IsAddr(Host(w)) {
		out["wan"] = free(w)
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// IsAddr is whether s is an IP address.
func IsAddr(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// Get walks a loaded document (config.Parse) by keys; a missing key or a non-mapping on the way is nil.
func Get(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(*config.Map)
		if !ok || m == nil {
			return nil
		}
		v, _ = m.Get(k)
	}
	return v
}

// List is the value at path as a list (nil when it is not one).
func List(v any, path ...string) []any {
	l, _ := Get(v, path...).([]any)
	return l
}

// Lans is the lan section as a list: schema 2 allows one zone as a mapping (`lan: {...}`) or several as a list.
func Lans(doc any) []any {
	switch v := Get(doc, "lan").(type) {
	case []any:
		return v
	case *config.Map:
		return []any{v}
	}
	return nil
}

// Str is a scalar as text: "" for nil, the YAML scalar otherwise; a list is its items joined with ", ".
func Str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case []any:
		var s []string
		for _, i := range x {
			s = append(s, Str(i))
		}
		return strings.Join(s, ", ")
	default:
		return fmt.Sprint(x)
	}
}

// On is a YAML boolean with a default.
func On(v any, def bool) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

// Network is the network of an interface address ("10.0.0.1/24" is 10.0.0.0/24); false when it is not one.
func Network(addr string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// Host is the address part of an interface address or a plain address ("10.0.0.1/24" is 10.0.0.1).
func Host(addr string) string {
	h, _, _ := strings.Cut(strings.TrimSpace(addr), "/")
	return h
}

// CanonRange writes a DHCP range as "lo - hi" whatever the spacing.
func CanonRange(s string) string {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(lo) + " - " + strings.TrimSpace(hi)
}

// SortedKeys is the keys of a map in order.
func SortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
