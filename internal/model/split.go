// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"fmt"
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// SplitMode is ha.mode's value for split-ha (R-SPLIT-1, Q-HA-48).
const SplitMode = "split"

// Split is ha.slices of a split-ha document (R-SPLIT-1): the slices, in the order written. Nil in every other mode.
type Split struct {
	Slices []*Slice `json:"slices"`
}

// Slice is the unit of failover in split-ha (R-SPLIT-1): the VIPs one node carries in normal operation, and the clients whose gateway they are.
type Slice struct {
	Name  string `json:"name"`
	Owner string `json:"owner"` // primary | secondary: the node that carries the slice when both are up
	// Vrid is this slice's VRRP instance (ha.vrid plus the slice's index, R-SPLIT-4).
	Vrid int64 `json:"vrid"`
	// Lan is the slice's VIP in each LAN zone, in the zones' order; Zone is the lan's name.
	Lan []SliceVip `json:"lan"`
	// Wan is the slice's WAN VIP, nil when the slices have none (R-SPLIT-6).
	Wan *Iface `json:"wan,omitempty"`
	// Ranges is the slice's pool in each zone (R-SPLIT-3), Reservations the reservation addresses named for it.
	Ranges       []SliceRange `json:"ranges,omitempty"`
	Reservations []netip.Addr `json:"reservations,omitempty"`
}

// SliceVip is a slice's VIP on one LAN zone.
type SliceVip struct {
	Zone string `json:"zone"`
	Vip  Iface  `json:"vip"`
}

// SliceRange is a slice's share of one zone's DHCP range.
type SliceRange struct {
	Zone  string  `json:"zone"`
	Range IPRange `json:"range"`
}

func resolveSplit(h dict, lans []*Lan) *Split {
	if str(get(h, "mode")) != SplitMode {
		return nil
	}
	vrid := i64(getd(h, "vrid", int64(10)))
	sp := &Split{}
	for i, e := range items(h, "slices") {
		d := e.(dict)
		s := &Slice{Name: str(get(d, "name")), Owner: str(get(d, "owner")), Vrid: vrid + int64(i)}
		lm := sub(d, "lan")
		for _, l := range lans {
			if truthy(get(lm, l.Name)) {
				s.Lan = append(s.Lan, SliceVip{Zone: l.Name, Vip: iface4(get(lm, l.Name))})
			}
		}
		if truthy(get(d, "wan")) {
			w := iface4(get(d, "wan"))
			s.Wan = &w
		}
		rm := sub(d, "ranges")
		for _, l := range lans {
			if truthy(get(rm, l.Name)) {
				lo, hi, err := validate.ParseRange(get(rm, l.Name))
				if err != nil {
					panic(err)
				}
				s.Ranges = append(s.Ranges, SliceRange{Zone: l.Name, Range: IPRange{lo, hi}})
			}
		}
		for _, rv := range items(d, "reservations") {
			s.Reservations = append(s.Reservations, ip4(rv))
		}
		sp.Slices = append(sp.Slices, s)
	}
	return sp
}

// IsSplit reports whether the HA pair runs split-ha (R-SPLIT-1).
func (h *Ha) IsSplit() bool { return h != nil && h.Split != nil }

// Mine lists the slices a node of the given role (primary or secondary) owns in normal operation.
func (sp *Split) Mine(role string) []*Slice {
	var out []*Slice
	for _, s := range sp.Slices {
		if s.Owner == role {
			out = append(out, s)
		}
	}
	return out
}

// VipIn is the slice's VIP in the zone.
func (s *Slice) VipIn(zone string) (Iface, bool) {
	for _, v := range s.Lan {
		if v.Zone == zone {
			return v.Vip, true
		}
	}
	return Iface{}, false
}

// SliceOf is the slice a client of zone with address ip belongs to (R-SPLIT-3): the slice that names the reservation, else the one whose range holds the address,
// else the first slice (the default gateway of a client no slice claims).
func (sp *Split) SliceOf(zone string, ip netip.Addr) *Slice {
	for _, s := range sp.Slices {
		for _, r := range s.Reservations {
			if r == ip {
				return s
			}
		}
	}
	for _, s := range sp.Slices {
		for _, r := range s.Ranges {
			if r.Zone == zone && r.Range.Lo.Compare(ip) <= 0 && ip.Compare(r.Range.Hi) <= 0 {
				return s
			}
		}
	}
	return sp.Slices[0]
}

// ClientNets lists the source addresses of a slice's clients in every zone as nftables-ready address expressions: its ranges and its named reservations (R-SPLIT-6).
func (s *Slice) ClientNets() []string {
	var out []string
	for _, r := range s.Ranges {
		out = append(out, fmt.Sprintf("%s-%s", r.Range.Lo, r.Range.Hi))
	}
	for _, a := range s.Reservations {
		out = append(out, a.String())
	}
	return out
}

// SplitLive reports whether the node is in split mode, where a live interface (every LAN zone and the WAN) carries no node IPv4 address: its
// zone's Addr is the network, every IPv4 address on it is a slice's VIP (R-SPLIT-12, Q-HA-49, Q-HA-58).
func (m *Model) SplitLive() bool { return m.Ha != nil && m.Ha.Split != nil }

// SplitLL is the fixed IPv6 link-local address of a split node on each LAN zone and the HA link, and its peer's (R-SPLIT-12): fe80::1 on the
// primary, fe80::2 on the secondary, so the elector pins its peer from the role alone (R-ELECT-21). ok is false outside split mode.
func (m *Model) SplitLL() (self, peer netip.Addr, ok bool) {
	if !m.SplitLive() {
		return netip.Addr{}, netip.Addr{}, false
	}
	a, b := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::2")
	if m.Ha.Role == "secondary" {
		return b, a, true
	}
	return a, b, true
}
