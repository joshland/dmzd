// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The rule model, phase 1 (Q-FW-21 A): aliases (R-FW-52), groups (R-FW-53), rules (R-FW-54).

// FwAlias is a firewall.aliases entry: Type host or network has Nets (either family); Type port has Ports.
type FwAlias struct {
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	Nets    []netip.Prefix `json:"nets,omitempty"`
	Ports   []PortRange    `json:"ports,omitempty"`
	Comment string         `json:"comment,omitempty"`
}

// PortRange is a port or a range Lo-Hi (Hi == Lo for one port).
type PortRange struct{ Lo, Hi int }

func (p PortRange) String() string {
	if p.Lo == p.Hi {
		return strconv.Itoa(p.Lo)
	}
	return fmt.Sprintf("%d-%d", p.Lo, p.Hi)
}

// FwGroup is a firewall.groups entry: a name for several interfaces.
type FwGroup struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

// FwRule is a firewall.rules entry (R-FW-54). Pos is its 1-based place in the list; ID is empty for a rule counted by position.
type FwRule struct {
	ID        string    `json:"id,omitempty"`
	Pos       int       `json:"pos"`
	Ifaces    []string  `json:"interfaces"`
	Group     string    `json:"group,omitempty"` // the group the interfaces come from, for display
	Action    string    `json:"action"`
	Proto     string    `json:"proto"`
	From      RuleSide  `json:"from"`
	To        RuleSide  `json:"to"`
	Ports     RulePorts `json:"ports"`
	FromPorts RulePorts `json:"from_ports"`
	Log       bool      `json:"log,omitempty"`
	Enabled   bool      `json:"enabled"`
	Comment   string    `json:"comment,omitempty"`
}

// CounterName is the rule's named counter (R-FW-55): rule_<id>, or rule_n<pos> without an id.
func (r FwRule) CounterName() string {
	if r.ID == "" {
		return fmt.Sprintf("rule_n%d", r.Pos)
	}
	return "rule_" + strings.Map(func(c rune) rune {
		if c == '-' {
			return '_'
		}
		return c
	}, r.ID)
}

// Label is how the rule is named in comments, logs and lists: its id, or #<pos>.
func (r FwRule) Label() string {
	if r.ID == "" {
		return fmt.Sprintf("#%d", r.Pos)
	}
	return r.ID
}

// RuleSide is a rule's from or to: Any, Self (to only), or Items (addresses, networks, alias names, interface names), Neg for a leading `!`.
type RuleSide struct {
	Any   bool     `json:"any,omitempty"`
	Self  bool     `json:"self,omitempty"`
	Neg   bool     `json:"neg,omitempty"`
	Items []string `json:"items,omitempty"`
}

func (s RuleSide) String() string {
	switch {
	case s.Any:
		return "any"
	case s.Self:
		return "self"
	}
	out := strings.Join(s.Items, ", ")
	if s.Neg {
		out = "!" + out
	}
	return out
}

// RulePorts are a rule's ports: an alias, or ranges; none is any.
type RulePorts struct {
	Alias  string      `json:"alias,omitempty"`
	Ranges []PortRange `json:"ranges,omitempty"`
}

func (p RulePorts) Empty() bool { return p.Alias == "" && len(p.Ranges) == 0 }

func (p RulePorts) String() string {
	if p.Alias != "" {
		return p.Alias
	}
	s := make([]string, len(p.Ranges))
	for i, r := range p.Ranges {
		s[i] = r.String()
	}
	return strings.Join(s, ", ")
}

// Alias is the alias of that name, or nil.
func (fw *Firewall) Alias(name string) *FwAlias {
	for i := range fw.Aliases {
		if fw.Aliases[i].Name == name {
			return &fw.Aliases[i]
		}
	}
	return nil
}

// IfaceNets are the configured networks of an interface a rule may name (R-FW-54): a zone's networks and IPv6 prefix, the static WAN's and an
// uplink's network, a plain interface's networks.
func (m *Model) IfaceNets(name string) []netip.Prefix {
	for _, l := range m.Lans {
		if l.Name == name {
			out := append([]netip.Prefix{}, l.Networks()...)
			if l.IPv6 != nil {
				out = append(out, l.IPv6.Prefix)
			}
			return out
		}
	}
	if m.Wan.Name == name {
		var out []netip.Prefix
		if m.Wan.Addr != nil {
			out = append(out, m.Wan.Addr.Net)
		}
		for _, s := range m.Wan.Secondary {
			if !containsPrefix(out, s.Net) {
				out = append(out, s.Net)
			}
		}
		if m.Wan.IPv6 != nil && m.Wan.IPv6.Addr != nil {
			out = append(out, m.Wan.IPv6.Addr.Net)
		}
		return out
	}
	for _, u := range m.Uplinks {
		if u.Name == name && u.Addr != nil {
			return []netip.Prefix{u.Addr.Net}
		}
	}
	for _, it := range m.Interfaces {
		if it.Name == name {
			out := make([]netip.Prefix, 0, len(it.Addrs))
			for _, a := range it.Addrs {
				out = append(out, a.Net)
			}
			return out
		}
	}
	if ns := m.Namespace(name); ns != nil {
		return ns.ZoneNets()
	}
	return nil
}

// ZoneNets are a VPN namespace's networks as a zone (R-FW-61): its WireGuard tunnels' address networks and every network its peers route (a
// device's address, a site's networks, an IPsec tunnel's peer networks), in order, without repeats and without a network inside another. The traffic the namespace may send through
// its link is from these.
func (ns *Namespace) ZoneNets() []netip.Prefix {
	var out []netip.Prefix
	add := func(n netip.Prefix) {
		if n.IsValid() && !containsPrefix(out, n) {
			out = append(out, n)
		}
	}
	for _, t := range ns.Tunnels {
		add(t.Addr.Net)
	}
	for _, t := range ns.PolicyTunnels() {
		for _, n := range t.Networks() {
			add(n)
		}
	}
	// a network inside another is dropped: nft refuses overlapping intervals in one set, and the wider one already covers it
	var kept []netip.Prefix
	for i, n := range out {
		inside := false
		for j, o := range out {
			if i != j && o.Bits() < n.Bits() && o.Contains(n.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			kept = append(kept, n)
		}
	}
	return kept
}

// RuleDev is the device a rule's interface name matches (R-FW-61): a VPN namespace's link vh-<ns>, otherwise the name itself.
func (m *Model) RuleDev(name string) string {
	if ns := m.Namespace(name); ns != nil && !m.isDevice(name) {
		return ns.VethHost()
	}
	return name
}

// isDevice reports a name of the WAN, a LAN zone, an uplink or a plain interface.
func (m *Model) isDevice(name string) bool {
	if m.Wan.Name == name {
		return true
	}
	for _, l := range m.Lans {
		if l.Name == name {
			return true
		}
	}
	for _, u := range m.Uplinks {
		if u.Name == name {
			return true
		}
	}
	for _, it := range m.Interfaces {
		if it.Name == name {
			return true
		}
	}
	return false
}

// resolveFwRules reads firewall.aliases, firewall.groups and firewall.rules from a validated document (R-FW-52 to R-FW-54).
func resolveFwRules(f dict, fw *Firewall) {
	for _, x := range items(f, "aliases") {
		d := x.(dict)
		a := FwAlias{Name: str(get(d, "name")), Type: str(get(d, "type")), Comment: str(getd(d, "comment", ""))}
		for _, it := range items(d, "items") {
			if a.Type == "port" {
				a.Ports = append(a.Ports, portRange(it))
				continue
			}
			if p, ok := rulePrefix(str(it)); ok {
				a.Nets = append(a.Nets, p)
			}
		}
		fw.Aliases = append(fw.Aliases, a)
	}
	groups := map[string][]string{}
	if g, ok := get(f, "groups").(dict); ok {
		for _, k := range g.Keys() {
			grp := FwGroup{Name: str(k), Members: strList(get(g, str(k)))}
			fw.Groups = append(fw.Groups, grp)
			groups[grp.Name] = grp.Members
		}
	}
	for i, x := range items(f, "rules") {
		d := x.(dict)
		r := FwRule{ID: str(getd(d, "id", "")), Pos: i + 1, Action: str(get(d, "action")), Proto: str(getd(d, "proto", "any")),
			Log: truthy(getd(d, "log", false)), Enabled: truthy(getd(d, "enabled", true)), Comment: str(getd(d, "comment", ""))}
		switch v := get(d, "interface").(type) {
		case string:
			if mem, ok := groups[v]; ok {
				r.Ifaces, r.Group = mem, v
			} else {
				r.Ifaces = []string{v}
			}
		default:
			r.Ifaces = strList(v)
		}
		r.From, r.To = ruleSide(get(d, "from")), ruleSide(get(d, "to"))
		r.Ports, r.FromPorts = rulePorts(get(d, "ports"), fw), rulePorts(get(d, "from_ports"), fw)
		fw.Rules = append(fw.Rules, r)
	}
}

func ruleSide(v any) RuleSide {
	if v == nil {
		return RuleSide{Any: true}
	}
	vals, isL := v.([]any)
	if !isL {
		vals = []any{v}
	}
	var s RuleSide
	for _, x := range vals {
		t := strings.TrimSpace(str(x))
		if strings.HasPrefix(t, "!") {
			s.Neg, t = true, strings.TrimPrefix(t, "!")
		}
		switch t {
		case "any":
			return RuleSide{Any: true}
		case "self":
			s.Self = true
		default:
			s.Items = append(s.Items, t)
		}
	}
	return s
}

func rulePorts(v any, fw *Firewall) RulePorts {
	if v == nil {
		return RulePorts{}
	}
	if s, ok := v.(string); ok && fw.Alias(s) != nil {
		return RulePorts{Alias: s}
	}
	vals, isL := v.([]any)
	if !isL {
		vals = []any{v}
	}
	var p RulePorts
	for _, x := range vals {
		p.Ranges = append(p.Ranges, portRange(x))
	}
	return p
}

func portRange(x any) PortRange {
	if n, ok := x.(int64); ok {
		return PortRange{int(n), int(n)}
	}
	a, b, found := strings.Cut(str(x), "-")
	lo, _ := strconv.Atoi(strings.TrimSpace(a))
	if !found {
		return PortRange{lo, lo}
	}
	hi, _ := strconv.Atoi(strings.TrimSpace(b))
	return PortRange{lo, hi}
}

// rulePrefix reads an address (as a host prefix) or a network.
func rulePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// RuleOpens says whether an enabled pass rule accepts proto/port to the box from anyone on zone l's interface (R-FW-58: an expanded preset is a
// rule, and a note about the preset must count it).
func (m *Model) RuleOpens(l *Lan, proto string, port int) bool {
	for _, r := range m.Firewall.Rules {
		if !r.Enabled || r.Action != "pass" || !slices.Contains(r.Ifaces, l.Name) || !r.From.Any || !(r.To.Self || r.To.Any) || len(r.To.Items) > 0 {
			continue
		}
		if r.Proto != "any" && r.Proto != proto && r.Proto != "tcp/udp" {
			continue
		}
		if r.Proto == "any" || (r.Ports.Empty() && r.FromPorts.Empty()) {
			return true
		}
		if r.Ports.Alias != "" || !r.FromPorts.Empty() {
			continue
		}
		for _, p := range r.Ports.Ranges {
			if p.Lo <= port && port <= p.Hi {
				return true
			}
		}
	}
	return false
}
