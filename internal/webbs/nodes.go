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
