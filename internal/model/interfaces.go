// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"
	"strconv"
	"strings"
)

// Interface is one `interfaces` entry (R-NET-17, Q-NET-11 A): a NIC with addresses and no role. Link.Addr is nil; the addresses are in Addrs.
type Interface struct {
	Link
	Dummy  bool      `json:"dummy,omitempty"` // Q-NET-12: `kind: dummy`, a device dmzd creates (a loopback address); no NIC
	Addrs  []Iface   `json:"addresses"`
	Routes []IfRoute `json:"routes"`
}

// IfRoute is a route of a plain interface: To through Via, on the interface (R-NET-17).
type IfRoute struct {
	To  netip.Prefix `json:"to"`
	Via netip.Addr   `json:"via"`
}

// resolveInterfaces reads `interfaces` from a validated document (R-NET-17); nil without it.
func resolveInterfaces(cfg dict) []*Interface {
	list := items(cfg, "interfaces")
	if len(list) == 0 {
		return nil
	}
	out := make([]*Interface, 0, len(list))
	for _, x := range list {
		d := x.(dict)
		it := &Interface{Link: physLink(d, ""), Dummy: str(get(d, "kind")) == "dummy", Addrs: []Iface{}, Routes: []IfRoute{}}
		for _, a := range items(d, "addresses") {
			if ifc, ok := parseIfaceAny(str(a)); ok {
				it.Addrs = append(it.Addrs, ifc)
			}
		}
		for _, r := range items(d, "routes") {
			rd := r.(dict)
			to, err1 := netip.ParsePrefix(strings.TrimSpace(str(get(rd, "to"))))
			via, err2 := netip.ParseAddr(strings.TrimSpace(str(get(rd, "via"))))
			if err1 == nil && err2 == nil {
				it.Routes = append(it.Routes, IfRoute{To: to.Masked(), Via: via})
			}
		}
		out = append(out, it)
	}
	return out
}

// parseIfaceAny reads "addr/bits" of either family into an Iface (host bits kept in Addr, Net masked).
func parseIfaceAny(s string) (Iface, bool) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return Iface{}, false
	}
	ip, err := netip.ParseAddr(a)
	n, err2 := strconv.Atoi(b)
	if err != nil || err2 != nil {
		return Iface{}, false
	}
	p, err := ip.Prefix(n)
	if err != nil {
		return Iface{}, false
	}
	return Iface{Addr: ip, Net: p}, true
}
