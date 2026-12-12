// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"net/netip"
	"strings"
)

// The effective BGP policy of a neighbor (R-RTG-15, R-RTG-16, Q-RTG-7 option B): what the admin's few keys and the zone's remote_networks come to. The renderer writes the
// BIRD filter from this value and `dmzctl validate` prints it, so what is printed is what is rendered. The guards of R-RTG-12 to R-RTG-14 are not part of it: they come first
// in the filter whatever this says.

// BGPMartians are the prefixes no BGP peer may announce, each with every longer prefix inside it (R-BGP-11): this network, loopback, link-local, the IETF protocol block, the
// documentation blocks, the benchmark block, multicast and the reserved class E. RFC 1918 and 100.64.0.0/10 are not here: private site networks are the normal case.
var BGPMartians = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}

// BGPDeny is one network a neighbor's routes are refused in (with every longer prefix), and why.
type BGPDeny struct {
	Net netip.Prefix
	Why string
}

// BGPAnnounce is what a neighbor is told: sources, and networks (a network is announced when the table holds it from a source other than BGP, unless Learned says otherwise).
type BGPAnnounce struct {
	Connected, Static, Learned bool
	Nets                       []netip.Prefix
	Filter                     string // the named export filter, which then says it all
}

// BGPPolicy is the effective policy of one neighbor.
type BGPPolicy struct {
	Zone       string         // the LAN zone the session arrives on, "" for the WAN or none
	Learn      bool           // the zone says learn: bgp
	Bound      []netip.Prefix // the zone's allow set (remote_networks), nil when the zone has none
	Restricted bool           // false: nothing narrows the guards (a neighbor with no accept and no bound)
	Accept     []netip.Prefix // what is believed, each with every longer prefix; with Restricted and empty: nothing
	AcceptWhy  string
	Narrowed   []string  // Q-RTG-8: accept entries not inside the zone's bound, each with what it came to ("10.0.0.0/8 -> 10.12.1.0/24, 10.50.1.0/24", "172.16.0.0/12 -> nothing on this zone")
	Deny       []BGPDeny // refused before Accept is looked at: the zone's deny set and every other zone's remote networks
	Announce   BGPAnnounce
}

// PrefixSetNets is the networks of a routing.prefix_sets entry.
func (m *Model) PrefixSetNets(name string) ([]netip.Prefix, bool) {
	if m.Routing == nil {
		return nil, false
	}
	for _, s := range m.Routing.PrefixSets {
		if s.Name == name {
			return s.Nets, true
		}
	}
	return nil, false
}

// expandSets turns accept/announce entries into networks; keywords are left to the caller (it passes the ones it handles) and returned in kw.
func (m *Model) expandSets(entries []string) (nets []netip.Prefix, kw []string) {
	for _, e := range entries {
		if p, err := netip.ParsePrefix(e); err == nil {
			nets = append(nets, p.Masked())
		} else if set, ok := m.PrefixSetNets(e); ok {
			nets = append(nets, set...)
		} else {
			kw = append(kw, e)
		}
	}
	return nets, kw
}

// BGPZone is the LAN zone a neighbor's session arrives on, nil for the WAN or none.
func (m *Model) BGPZone(n BGPNeighbor) *Lan {
	dev := m.NeighborDev(n)
	for _, l := range m.Lans {
		if l.Name == dev {
			return l
		}
	}
	return nil
}

// BGPPolicyOf computes the effective policy of a neighbor (R-RTG-15, R-RTG-16).
func (m *Model) BGPPolicyOf(n BGPNeighbor) BGPPolicy {
	var p BGPPolicy
	zone := m.BGPZone(n)
	for _, l := range m.Lans { // every other zone's remote networks are an implicit deny (R-RTG-15)
		if l == zone {
			continue
		}
		for _, r := range l.Remote {
			p.Deny = append(p.Deny, BGPDeny{r, "remote network of zone " + l.Zone})
		}
	}
	if zone != nil {
		p.Zone, p.Learn = zone.Zone, zone.RemoteLearn == "bgp"
		p.Bound = zone.Remote
		for _, d := range zone.RemoteDeny {
			p.Deny = append(p.Deny, BGPDeny{d, "deny of zone " + zone.Zone})
		}
	}
	nets, kw := m.expandSets(n.Accept)
	switch {
	case len(nets) > 0:
		p.Restricted, p.Accept = true, nets
		p.AcceptWhy = "accept: " + strings.Join(n.Accept, ", ")
		if len(p.Bound) > 0 { // Q-RTG-8: the zone is the ceiling, accept the loss limiter under it; a wider entry is narrowed to the zone, not refused
			p.Accept, p.Narrowed = NarrowToBound(nets, p.Bound)
		}
	case len(kw) == 1 && kw[0] == "none":
		p.Restricted, p.AcceptWhy = true, "accept: none"
	case len(p.Bound) > 0: // the neighbor's default is the zone's bound (Q-RTG-7)
		p.Restricted, p.Accept = true, p.Bound
		p.AcceptWhy = "the remote_networks of zone " + p.Zone
	}
	a := &p.Announce
	switch {
	case n.Export != "":
		a.Filter = n.Export
	case len(n.Announce) > 0:
		nets, kw := m.expandSets(n.Announce)
		a.Nets = nets
		for _, k := range kw {
			switch k {
			case "connected":
				a.Connected = true
			case "static":
				a.Static = true
			case "learned":
				a.Learned = true
			case "any":
				a.Connected, a.Static, a.Learned = true, true, true
			}
		}
	default: // `redistribute` is the alias of announce: connected and static
		for _, r := range n.Redistribute {
			a.Connected = a.Connected || r == "connected"
			a.Static = a.Static || r == "static"
		}
	}
	return p
}

// WarnsAcceptsAny reports the zero-configuration case (Q-RTG-7): nothing narrows what the guards let through.
func (p BGPPolicy) WarnsAcceptsAny() bool { return !p.Restricted }

func prefixList(l []netip.Prefix) string {
	var s []string
	for _, p := range l {
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// BGPReport is what `dmzctl validate` prints (R-RTG-16): per neighbor the effective accepted, refused and announced sets and the limit, then (R-BGP-15) the same for each VPN
// site peer that runs BIRD.
func (m *Model) BGPReport() []string {
	var out []string
	if m.Routing != nil && m.Routing.BGP != nil {
		for _, n := range m.Routing.BGP.Neighbors {
			out = append(out, m.bgpNeighborReport(n)...)
		}
	}
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.Routing == "bird" {
				out = append(out, m.vpnPeerReport(t, p)...)
			}
		}
	}
	return out
}

func (m *Model) bgpNeighborReport(n BGPNeighbor) []string {
	p := m.BGPPolicyOf(n)
	on := ""
	if dev := m.NeighborDev(n); dev != "" {
		on = " on " + dev
	}
	limit := n.MaxPrefixes
	if limit <= 0 {
		limit = 1000
	}
	row := func(k, v, why string) string {
		s := fmt.Sprintf("  %-10s%s", k, v)
		if why != "" {
			s += "   (" + why + ")"
		}
		return s
	}
	out := []string{fmt.Sprintf("bgp neighbor %s (AS %d, %s%s)", n.Name, n.ASN, n.Address, on)}
	switch {
	case !p.Restricted:
		out = append(out, row("accepts", "any prefix the guards allow", "no accept: and no remote_networks on the zone"))
	case len(p.Accept) == 0:
		out = append(out, row("accepts", "nothing", p.AcceptWhy))
	default:
		out = append(out, row("accepts", prefixList(p.Accept)+" or longer", p.AcceptWhy))
	}
	refuse := []string{}
	if !n.AllowDefault {
		refuse = append(refuse, "0.0.0.0/0")
	}
	refuse = append(refuse, "martians")
	for _, o := range m.birdOwn() {
		refuse = append(refuse, o.String()+" (this box)")
	}
	for _, d := range p.Deny {
		refuse = append(refuse, d.Net.String()+" ("+d.Why+")")
	}
	out = append(out, row("refuses", strings.Join(refuse, ", "), ""))
	out = append(out, row("limit", fmt.Sprintf("%d prefixes, then the session restarts", limit), ""))
	a := p.Announce
	var ann, re []string
	switch {
	case a.Filter != "":
		ann = append(ann, "what the export filter "+a.Filter+" says")
	default:
		if a.Connected {
			ann = append(ann, "connected")
		}
		if a.Static {
			ann = append(ann, "static")
		}
		if len(a.Nets) > 0 {
			ann = append(ann, prefixList(a.Nets))
		}
		if a.Learned {
			ann = append(ann, "learned")
		}
	}
	if len(ann) == 0 {
		ann = []string{"nothing"}
	}
	out = append(out, row("announces", strings.Join(ann, ", "), ""))
	switch {
	case a.Learned:
		var from []string
		for _, o := range m.Routing.BGP.Neighbors {
			if o.Name != n.Name {
				from = append(from, o.Name)
			}
		}
		re = []string{"routes learned from " + strings.Join(from, ", ")}
		if len(from) == 0 {
			re = []string{"declared, but there is no other neighbor to learn from"}
		}
	case a.Filter != "":
		re = []string{"as the export filter says (R-RTG-14)"}
	default:
		re = []string{"none"}
	}
	return append(out, row("re-export", strings.Join(re, ""), ""))
}

// birdOwn is the networks this box is attached to (every LAN network and the WAN's), the same set the renderer refuses.
func (m *Model) birdOwn() []netip.Prefix {
	out := append([]netip.Prefix{}, m.LanNetworks()...)
	add := func(p netip.Prefix) {
		for _, x := range out {
			if x == p {
				return
			}
		}
		out = append(out, p)
	}
	if m.Wan.Addr != nil {
		add(m.Wan.Addr.Net)
	}
	for _, s := range m.Wan.Secondary {
		add(s.Net)
	}
	return out
}

// BGPOwnNets is the networks every BGP session refuses (R-BGP-11).
func (m *Model) BGPOwnNets() []netip.Prefix { return m.birdOwn() }

// vpnPeerReport is R-BGP-15: a site peer accepts its remote_prefixes minus the guards and is told the LAN networks.
func (m *Model) vpnPeerReport(t *Tunnel, p *Peer) []string {
	asn := int64(0)
	if p.BgpASN != nil {
		asn = *p.BgpASN
	}
	ip := ""
	if p.IP != nil {
		ip = p.IP.String()
	}
	limit := p.BgpMaxPrefixes
	if limit <= 0 {
		limit = 1000
	}
	refuse := []string{"martians"}
	for _, o := range m.birdOwn() {
		refuse = append(refuse, o.String()+" (this box)")
	}
	return []string{
		fmt.Sprintf("bgp site %s (AS %d, %s via tunnel %s)", p.Name, asn, ip, t.Name),
		"  accepts   " + prefixList(p.Prefixes) + " or longer   (remote_prefixes, minus what is refused)",
		"  refuses   " + strings.Join(refuse, ", "),
		fmt.Sprintf("  limit     %d prefixes, then the session restarts", limit),
		"  announces " + prefixList(m.LanNetworks()) + "   (the LAN networks)",
		"  re-export none",
	}
}

// NarrowToBound is Q-RTG-8: each accept network inside a bound network stays; a wider one becomes the bound networks inside it (and is listed in narrowed with
// what it came to); one that overlaps no bound network comes to nothing and is listed too (the validator refuses only a list in which every entry does). The result keeps the order and has no duplicates.
func NarrowToBound(accept, bound []netip.Prefix) (out []netip.Prefix, narrowed []string) {
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, a := range accept {
		inside := false
		for _, b := range bound {
			if b.Bits() <= a.Bits() && b.Contains(a.Addr()) {
				inside = true
				break
			}
		}
		if inside {
			add(a)
			continue
		}
		var got []netip.Prefix
		for _, b := range bound {
			if a.Bits() <= b.Bits() && a.Contains(b.Addr()) {
				got = append(got, b)
				add(b)
			}
		}
		if len(got) > 0 {
			narrowed = append(narrowed, a.String()+" -> "+prefixList(got))
		} else {
			narrowed = append(narrowed, a.String()+" -> nothing on this zone")
		}
	}
	return out, narrowed
}
