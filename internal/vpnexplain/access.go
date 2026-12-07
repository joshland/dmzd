// SPDX-License-Identifier: GPL-2.0-only

package vpnexplain

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Summary is the access summary of one peer (R-VPN-24): the LAN, INTERNET and OTHER TUNNELS columns. NatIP is empty without internet access.
type Summary struct {
	LAN, Internet, Tunnels string
	NatIP                  string
}

// Marker reports whether the effective policy has a `permit internet` rule: the peer is marked [INTERNET] in `dmzctl status`, `vpn status`,
// `vpn client list` (column ACCESS) and `vpn map` (R-VPN-25).
func Marker(t *model.Tunnel, p *model.Peer) bool { return t.EffectivePolicy(p).HasInternet() }

func fmtPorts(r *model.Rule) string {
	if r.Proto == nil || *r.Proto == "" {
		return "any"
	}
	if len(r.Ports) == 0 {
		return *r.Proto
	}
	parts := make([]string, len(r.Ports))
	for i, p := range r.Ports {
		if p[0] == p[1] {
			parts[i] = strconv.FormatInt(p[0], 10)
		} else {
			parts[i] = strconv.FormatInt(p[0], 10) + "-" + strconv.FormatInt(p[1], 10)
		}
	}
	return *r.Proto + "/" + strings.Join(parts, ",")
}

func hasProto(r *model.Rule) bool { return r.Proto != nil && *r.Proto != "" }

func prefixOf(r *model.Rule) netip.Prefix { p, _ := r.Value.(netip.Prefix); return p }

func denyLabel(r *model.Rule) string {
	base := "lan"
	if r.Kind != "lan" {
		base = fmt.Sprint(r.Value)
	}
	if hasProto(r) {
		base += " " + fmtPorts(r)
	}
	return base
}

func overlapsAny(p netip.Prefix, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Overlaps(p) {
			return true
		}
	}
	return false
}

// InboundReaches reports whether tunnel dst's inbound policy lets anything from tunnel src in (SR-013, R-VPN-24): walking the inbound rules in
// order, a permit `from:` the source tunnel or a CIDR overlapping its networks answers yes (a permit for some ports counts), a deny `from:`
// the source tunnel without a proto answers no, else the inbound default. It reads the destination tunnel's policy, never a peer's.
func InboundReaches(src, dst *model.Tunnel) bool {
	pol := &dst.Policy
	for i := range pol.InboundRules {
		r := &pol.InboundRules[i]
		if r.Action == "permit" && ((r.Kind == "tunnel" && r.Value == any(src.Name)) || (r.Kind == "net" && overlapsAny(prefixOf(r), src.Networks()))) {
			return true
		}
		if r.Action == "deny" && r.Kind == "tunnel" && r.Value == any(src.Name) && !hasProto(r) {
			return false
		}
	}
	return pol.InboundDefault == "allow"
}

// AccessSummary is the order-aware access summary of a peer's effective policy (R-VPN-24): a deny only subtracts from the permits that come
// after it.
func AccessSummary(m *model.Model, t *model.Tunnel, peer *model.Peer) Summary {
	pol := t.EffectivePolicy(peer)
	var lanAllow, inet, tuns []string
	var denies []*model.Rule
	lanNets := m.LanNetworks()
	lanRelated := func(r *model.Rule) bool {
		return r.Kind == "lan" || (r.Kind == "net" && overlapsAny(prefixOf(r), lanNets))
	}
	for i := range pol.Rules {
		r := &pol.Rules[i]
		switch {
		case lanRelated(r):
			if r.Action == "deny" {
				denies = append(denies, r)
				continue
			}
			entry := fmtPorts(r)
			if r.Kind != "lan" {
				entry += " " + fmt.Sprint(r.Value)
			}
			var ex []string
			for _, d := range denies {
				protoOK := !hasProto(d) || !hasProto(r) || *d.Proto == *r.Proto
				if protoOK && (r.Kind == "lan" || d.Kind == "lan" || prefixOf(d).Overlaps(prefixOf(r))) {
					ex = append(ex, denyLabel(d))
				}
			}
			if len(ex) > 0 {
				entry += " (not " + strings.Join(ex, ", ") + ")"
			}
			lanAllow = append(lanAllow, entry)
		case r.Kind == "internet" && r.Action == "permit":
			inet = append(inet, fmtPorts(r))
		case r.Kind == "tunnel" && r.Action == "permit":
			if o := m.PolicyTunnel(fmt.Sprint(r.Value)); o != nil && InboundReaches(t, o) {
				tuns = append(tuns, o.Name)
			}
		case r.Kind == "net" && r.Action == "permit":
			lanAllow = append(lanAllow, fmtPorts(r)+" "+fmt.Sprint(r.Value))
		}
	}
	var s Summary
	if pol.Default == "allow" {
		s.LAN = "ALL"
		if len(denies) > 0 {
			labels := make([]string, len(denies))
			for i, d := range denies {
				labels[i] = denyLabel(d)
			}
			s.LAN += " (not " + strings.Join(labels, ", ") + ")"
		}
		for _, o := range m.PolicyTunnels() {
			if o.Name != t.Name && !o.Isolated && !t.Isolated && InboundReaches(t, o) {
				tuns = append(tuns, o.Name)
			}
		}
	} else {
		s.LAN = strings.Join(lanAllow, "; ")
		if s.LAN == "" {
			s.LAN = "-"
		}
	}
	s.Internet = "-"
	if len(inet) > 0 {
		full := false
		for _, x := range inet {
			full = full || x == "any"
		}
		s.NatIP = "WAN address"
		if eg := pol.EgressIP; eg != nil {
			s.NatIP = eg.String()
		} else if ns := m.NatSource(); ns != nil {
			s.NatIP = ns.String()
		}
		kind := "FULL"
		if !full {
			kind = "LIMITED " + strings.Join(inet, ", ")
		}
		s.Internet = kind + "  nat -> " + s.NatIP
	}
	seen := map[string]bool{}
	var uniq []string
	for _, n := range tuns {
		if !seen[n] {
			seen[n] = true
			uniq = append(uniq, n)
		}
	}
	s.Tunnels = strings.Join(uniq, ", ")
	if s.Tunnels == "" {
		s.Tunnels = "-"
	}
	return s
}

// AccessRow is one row of `vpn access`.
type AccessRow struct {
	Peer string // "<peer> (<tunnel>)"
	Summary
}

// AccessRows lists every peer of every tunnel in model order; onlyInternet keeps those with internet egress (R-VPN-24, 13).
func AccessRows(m *model.Model, onlyInternet bool) []AccessRow {
	var rows []AccessRow
	for _, t := range m.PolicyTunnels() {
		for _, p := range t.Peers {
			s := AccessSummary(m, t, p)
			if onlyInternet && s.NatIP == "" {
				continue
			}
			rows = append(rows, AccessRow{Peer: fmt.Sprintf("%s (%s)", p.Name, t.Name), Summary: s})
		}
	}
	return rows
}

// FormatAccess is the output of `dmzctl vpn access [--internet]` (13): the aligned table, or `no peers` / `no peer has internet access`.
func FormatAccess(m *model.Model, onlyInternet bool) string {
	rows := AccessRows(m, onlyInternet)
	if len(rows) == 0 {
		if onlyInternet {
			return "no peer has internet access\n"
		}
		return "no peers\n"
	}
	nets := make([]string, 0)
	for _, n := range m.LanNetworks() {
		nets = append(nets, n.String())
	}
	cells := [][]string{{"PEER (tunnel)", "LAN " + strings.Join(nets, ", "), "INTERNET", "OTHER TUNNELS"}}
	for _, r := range rows {
		cells = append(cells, []string{r.Peer, r.LAN, r.Internet, r.Tunnels})
	}
	return Table(cells)
}

// Table aligns the cells (the first row is the header) with two spaces between the columns and no trailing blanks, as dmzctl's tables are.
func Table(cells [][]string) string {
	w := make([]int, len(cells[0]))
	for _, r := range cells {
		for i, c := range r {
			if n := utf8.RuneCountInString(c); n > w[i] {
				w[i] = n
			}
		}
	}
	var b strings.Builder
	for _, r := range cells {
		var l []string
		for i, c := range r {
			l = append(l, c+strings.Repeat(" ", w[i]-utf8.RuneCountInString(c)))
		}
		b.WriteString(strings.TrimRight(strings.Join(l, "  "), " ") + "\n")
	}
	return b.String()
}
