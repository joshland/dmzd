// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net"
	"net/netip"
	"strconv"
)

// APIConf is the `api` section (schema v2; Q-API-3, R-API-14): the API's network listener. Listen is IP:PORT as written; Addr and Port are its parts and
// Iface the LAN device that carries the address (the validator refuses an address no LAN has).
type APIConf struct {
	Listen string     `json:"listen"`
	Addr   netip.Addr `json:"addr"`
	Port   int        `json:"port"`
	Iface  string     `json:"iface"`
}

func resolveAPI(cfg dict, lans []*Lan) *APIConf {
	d, ok := get(cfg, "api").(dict)
	if !ok {
		return nil
	}
	l, present := d.Get("listen")
	if !present {
		return nil
	}
	s := str(l)
	host, port, _ := net.SplitHostPort(s)
	a := must(netip.ParseAddr(host)).Unmap()
	p, _ := strconv.Atoi(port)
	out := &APIConf{Listen: s, Addr: a, Port: p}
	for _, z := range lans {
		if LanHasOwnAddr(z, a) {
			out.Iface = z.Name
			break
		}
	}
	return out
}

// LanHasOwnAddr says whether a is one of the LAN's own static addresses: its address, a secondary, or its IPv6 address (not a VIP).
func LanHasOwnAddr(z *Lan, a netip.Addr) bool {
	if z.Addr != nil && z.Addr.Addr == a {
		return true
	}
	for _, s := range z.Secondary {
		if s.Addr == a {
			return true
		}
	}
	return z.IPv6 != nil && z.IPv6.Addr.Addr == a
}
