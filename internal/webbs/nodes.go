// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// explicitPeers reads the `--node` entries (R-WEB-26): an IPv4 or IPv6 address (a link-local one with its zone), a host name, each with an optional
// `:port` (default PairPort). An entry that is one of this machine's own addresses is dropped, and so is a repeat; an entry that cannot be read is
// returned in `bad` with the reason, and the rest are used. A named peer has no announced certificate: the pairing proof binds the certificate it presents.
func explicitPeers(nodes []string, own []netip.Addr, resolve func(string) ([]netip.Addr, error)) (peers []Peer, bad []string) {
	isOwn := func(a netip.Addr) bool {
		a = a.WithZone("").Unmap()
		for _, o := range own {
			if o.WithZone("").Unmap() == a {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, raw := range nodes {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		host, port := e, PairPort
		if ap, err := netip.ParseAddrPort(e); err == nil {
			host, port = ap.Addr().String(), int(ap.Port())
		} else if h, p, err := net.SplitHostPort(e); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				bad = append(bad, fmt.Sprintf("%s: %q is not a port", e, p))
				continue
			}
			host, port = h, n
		} else {
			host = strings.Trim(e, "[]")
		}
		var addr netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addr = a
		} else {
			rs, err := resolve(host)
			if err != nil || len(rs) == 0 {
				bad = append(bad, fmt.Sprintf("%s: cannot resolve it", e))
				continue
			}
			addr = rs[0]
			skip := false
			for _, r := range rs {
				if isOwn(r) {
					skip = true
				}
			}
			if skip {
				continue
			}
		}
		if isOwn(addr) {
			continue
		}
		a := net.JoinHostPort(addr.String(), strconv.Itoa(port))
		if seen[a] {
			continue
		}
		seen[a] = true
		peers = append(peers, Peer{Name: a, Addr: a})
	}
	return peers, bad
}

// ownAddrs is every address of this machine's interfaces plus the host of the page's listen address (0.0.0.0 and :: are not addresses of anyone).
func ownAddrs(listen string) []netip.Addr {
	var out []netip.Addr
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok {
				if ap, ok := netip.AddrFromSlice(ipn.IP); ok {
					out = append(out, ap)
				}
			}
		}
	}
	if h, _, err := net.SplitHostPort(listen); err == nil {
		if a, err := netip.ParseAddr(h); err == nil && !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}

func lookupAddrs(host string) ([]netip.Addr, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// nodeListenAddr is where a node started with `--node` also offers its pairing channel so that a named peer can reach it: the page's own network address
// on the pairing port. Loopback gives "" (nothing to reach).
func nodeListenAddr(listen string) string {
	h, _, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	if a, err := netip.ParseAddr(h); err == nil && a.IsLoopback() {
		return ""
	}
	return net.JoinHostPort(h, strconv.Itoa(PairPort))
}

// IfaceAddrs is one interface and the prefixes configured on it, the input of MatchNodeIfaces.
type IfaceAddrs struct {
	Name     string
	Up       bool
	Prefixes []netip.Prefix
}

// NodeMatch says which interface a `--node` address belongs to (R-WEB-34): the address is this machine's own on Iface (Own), or lies in a network
// that Iface is connected to.
type NodeMatch struct {
	Entry string
	Addr  netip.Addr
	Iface string
	Own   bool
}

// MatchNodeIfaces looks every `--node` address (a host name or a port is not matched; an address with a port is) up against the interfaces of this
// machine, up ones first. A link-local address with a zone matches the interface of the zone.
func MatchNodeIfaces(nodes []string, ifs []IfaceAddrs) []NodeMatch {
	var out []NodeMatch
	for _, raw := range nodes {
		e := strings.TrimSpace(raw)
		var a netip.Addr
		if ap, err := netip.ParseAddrPort(e); err == nil {
			a = ap.Addr()
		} else if x, err := netip.ParseAddr(strings.Trim(e, "[]")); err == nil {
			a = x
		} else {
			continue
		}
		zone := a.Zone()
		a = a.WithZone("").Unmap()
		var best *NodeMatch
		for pass := 0; pass < 2 && best == nil; pass++ {
			for _, f := range ifs {
				if (pass == 0) != f.Up || (zone != "" && zone != f.Name) {
					continue
				}
				for _, p := range f.Prefixes {
					if p.Addr().Unmap() == a {
						best = &NodeMatch{Entry: e, Addr: a, Iface: f.Name, Own: true}
						break
					}
					if best == nil && (!a.IsLinkLocalUnicast() || zone != "") && p.Masked().Contains(a) && p.Bits() < p.Addr().BitLen() {
						best = &NodeMatch{Entry: e, Addr: a, Iface: f.Name}
					}
				}
				if best != nil && best.Own {
					break
				}
			}
		}
		if best != nil {
			out = append(out, *best)
		}
	}
	return out
}

// SystemIfaceAddrs reads this machine's interfaces for MatchNodeIfaces.
func SystemIfaceAddrs() []IfaceAddrs {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []IfaceAddrs
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		f := IfaceAddrs{Name: i.Name, Up: i.Flags&net.FlagUp != 0}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(n.IP); ok {
						ones, _ := n.Mask.Size()
						f.Prefixes = append(f.Prefixes, netip.PrefixFrom(ip, ones))
					}
				}
			}
		}
		out = append(out, f)
	}
	return out
}

// DescribeMatch is the console line for a match.
func DescribeMatch(m NodeMatch) string {
	if m.Own {
		return fmt.Sprintf("interface match found: %s is this machine's own address on %s; %s selected for pairing", m.Addr, m.Iface, m.Iface)
	}
	return fmt.Sprintf("interface match found: %s is on the network of %s; %s selected for pairing", m.Addr, m.Iface, m.Iface)
}
