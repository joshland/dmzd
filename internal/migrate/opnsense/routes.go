// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// zoneNet is a LAN zone as the migrator writes it: its networks and this node's addresses on it. The route checks read the zones the same way the
// validator does (internal/validate/routes.go), so a route the migrator maps is one the validator accepts.
type zoneNet struct {
	name  string
	nets  []netip.Prefix
	addrs []netip.Addr
}

// zoneOf is the zone of a LAN interface: its IPv4 network, and its IPv6 prefix when lan() writes one.
func zoneOf(i *iface) zoneNet {
	z := zoneNet{name: zoneName(i), nets: []netip.Prefix{i.addr.Masked()}, addrs: []netip.Addr{i.addr.Addr()}}
	if v6 := ipv6Prefix(i); v6.IsValid() {
		z.nets = append(z.nets, v6)
		z.addrs = append(z.addrs, i.v6.Addr())
	}
	return z
}

// gatewayAddr is a route's gateway: an address, or the name of a gateway in OPNsense/Gateways (its address). ok is false for a name that has none (dynamic).
func (c *conv) gatewayAddr(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	for _, g := range c.gatewayItems() {
		if s != "" && g.Str("name") == s {
			a, err := netip.ParseAddr(g.Str("gateway"))
			return a, err == nil
		}
	}
	return netip.Addr{}, false
}

// routes maps the enabled static routes (R-MIG-10) to `routes:`. A route whose next hop is not inside a LAN zone the migrator wrote, or whose
// destination overlaps a zone, the WAN or another route, is listed in the report with the reason. The mapped destinations are kept for the port
// forwards (R-MIG-6: a target behind a route is accepted).
func (c *conv) routes(wan *iface) []any {
	var out []any
	var done []netip.Prefix
	disabled := 0
	for _, g := range c.root.Children("staticroutes") {
		for _, n := range g.Children("route") {
			row := c.routeRow(n)
			if n.Flag("disabled") {
				disabled++
				row.Fate, row.Why = "disabled", "disabled in the export: left out"
				c.routeRows = append(c.routeRows, row)
				continue
			}
			to, via, why := c.routeOf(n, wan, done)
			if why != "" {
				c.rep.add(Unmapped, "static route", "%q: %s", n.Str("descr"), why)
				row.Fate, row.Why = "not migrated", why
				c.routeRows = append(c.routeRows, row)
				continue
			}
			row.Fate, row.Why = "mapped", "written to `routes:` via "+via.String()
			c.routeRows = append(c.routeRows, row)
			done = append(done, to)
			m := pyyaml.M("to", to.String(), "via", via.String())
			if d := n.Str("descr"); d != "" {
				m = append(m, pyyaml.KV{K: "name", V: d})
			}
			out = append(out, m)
		}
	}
	c.routeNets = done
	if len(out) > 0 {
		c.rep.add(Mapped, "static routes", "%d route(s) as `routes:`, next hops on the LAN zones", len(out))
	}
	if disabled > 0 {
		c.rep.add(Mapped, "static routes", "%d disabled route(s) left out", disabled)
	}
	return out
}

// routeRow is a route as the overview lists it (R-WEB-37): destination, the gateway as named and its address and interface, the description.
func (c *conv) routeRow(n *Node) OvRoute {
	r := OvRoute{Network: strings.TrimSpace(n.Str("network")), Descr: n.Str("descr"), Enabled: !n.Flag("disabled")}
	gw := n.Str("gateway")
	if _, err := netip.ParseAddr(gw); err == nil {
		r.Via = gw
	} else {
		r.Gateway = gw
		for _, g := range c.gatewayItems() {
			if gw != "" && g.Str("name") == gw {
				r.Iface = g.Str("interface")
				if a, err := netip.ParseAddr(g.Str("gateway")); err == nil {
					r.Via = a.String()
				}
			}
		}
	}
	return r
}

// routeOf reads one route and checks it the way the validator does (R-RT-1). why is the reason it is not mapped.
func (c *conv) routeOf(n *Node, wan *iface, done []netip.Prefix) (to netip.Prefix, via netip.Addr, why string) {
	to, err := netip.ParsePrefix(strings.TrimSpace(n.Str("network")))
	if err != nil {
		return to, via, "the network `" + n.Str("network") + "` is not a CIDR"
	}
	if to != to.Masked() {
		return to, via, "`" + to.String() + "` has host bits set: write the network address"
	}
	via, ok := c.gatewayAddr(n.Str("gateway"))
	if !ok {
		return to, via, "the gateway `" + n.Str("gateway") + "` is neither an address nor a gateway name with an IPv4 or IPv6 address"
	}
	if via.Is4() != to.Addr().Is4() {
		return to, via, "the network and the gateway are of different IP versions"
	}
	overlaps := func(p netip.Prefix) bool { return p.Overlaps(to) && p.Addr().Is4() == to.Addr().Is4() }
	for _, z := range c.zones {
		for _, p := range z.nets {
			if overlaps(p) {
				return to, via, fmt.Sprintf("%s overlaps the LAN zone %s", to, z.name)
			}
		}
	}
	if wan != nil && wan.addr.IsValid() && overlaps(wan.addr.Masked()) {
		return to, via, fmt.Sprintf("%s overlaps the WAN network %s", to, wan.addr.Masked())
	}
	for _, p := range done {
		if p == to {
			return to, via, fmt.Sprintf("duplicate of an earlier route (%s)", p)
		} else if overlaps(p) {
			return to, via, fmt.Sprintf("%s overlaps an earlier route (%s)", to, p)
		}
	}
	var in []zoneNet
	for _, z := range c.zones {
		for _, p := range z.nets {
			if p.Addr().Is4() == via.Is4() && p.Contains(via) {
				in = append(in, z)
				break
			}
		}
	}
	switch {
	case len(in) == 0:
		return to, via, "the next hop " + via.String() + " is not inside a LAN zone the migrator wrote: dmzd routes only through its own LAN zones"
	case len(in) > 1:
		return to, via, "the next hop " + via.String() + " is inside several LAN zones"
	}
	for _, a := range in[0].addrs {
		if a == via {
			return to, via, "the next hop " + via.String() + " is this node's own address"
		}
	}
	return to, via, ""
}

// inRoute is whether a destination is behind a route that was mapped (R-RT-3: a port forward may target it).
func (c *conv) inRoute(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range c.routeNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
