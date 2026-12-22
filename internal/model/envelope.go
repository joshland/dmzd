// SPDX-License-Identifier: GPL-2.0-only

package model

import "net/netip"

// A zone's remote_networks is an envelope (Q-RTG-9): an allow entry may hold networks the box has elsewhere (its zones, its WAN, its HA link,
// another zone's routes). Those are carved out of it wherever the entry becomes a set of client networks, so every set holds disjoint
// prefixes (an nftables interval set refuses overlapping ones) and a network the box owns is never a client of another zone.

// subtractPrefixes is p without every hole, as the fewest disjoint prefixes found by halving: p itself when no hole overlaps it, nothing when a
// hole holds it.
func subtractPrefixes(p netip.Prefix, holes []netip.Prefix) []netip.Prefix {
	hit := false
	for _, h := range holes {
		if !h.Overlaps(p) {
			continue
		}
		if h.Bits() <= p.Bits() { // h holds p
			return nil
		}
		hit = true
	}
	if !hit {
		return []netip.Prefix{p}
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	hiAddr := p.Addr().AsSlice()
	bit := p.Bits() // the bit that tells the two halves apart
	hiAddr[bit/8] |= 0x80 >> (bit % 8)
	hi, _ := netip.AddrFromSlice(hiAddr)
	return append(subtractPrefixes(lo, holes), subtractPrefixes(netip.PrefixFrom(hi, p.Bits()+1), holes)...)
}

// envelopeHoles are the networks carved out of zone l's remote networks (Q-RTG-9): every network the box has on another zone, the WAN or the
// HA link, the static routes and relay subnets of the other zones, and the other zones' remote networks.
func (m *Model) envelopeHoles(l *Lan) []netip.Prefix {
	var out []netip.Prefix
	for _, o := range m.Lans {
		if o == l {
			continue
		}
		out = append(out, o.Networks()...)
		out = append(out, o.Remote...)
	}
	for _, r := range m.Routes {
		if r.Zone != l.Zone {
			out = append(out, r.To)
		}
	}
	if m.Wan.Addr != nil {
		out = append(out, m.Wan.Addr.Net)
	}
	for _, s := range m.Wan.Secondary {
		out = append(out, s.Net)
	}
	if m.Ha != nil && m.Ha.Link.Addr != nil {
		out = append(out, m.Ha.Link.Addr.Net)
	}
	return out
}
