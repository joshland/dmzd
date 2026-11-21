// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Overview is what the export holds, in the shape the import page shows it (R-WEB-35): the interfaces with their static addresses, the virtual
// addresses, the DHCP pools, the resolver, the gateways and the counts of what is not migrated. It is read from the export and changes nothing.
type Overview struct {
	Product    string
	Hostname   string
	Interfaces []OvInterface
	VIPs       []OvVIP
	Gateways   []OvGateway
	DNS        OvDNS
	Routes     int
	Rules      int
	BGP        bool
	HA         bool
	// StaticRoutes are the static routes of the export with what became of each (R-WEB-37), in the migrator's own terms: the rows of the report.
	StaticRoutes []OvRoute
	// Tunnels are the gif (6in4) tunnels and what became of them; BGPNeighbors the neighbors of the export with their report lines.
	Tunnels      []OvTunnel
	BGPNeighbors []OvRow
}

// OvRoute is one static route. Fate is "mapped", "not migrated" or "disabled"; Why is the report's reason. Gateway is the name as written, Via its address
// (empty for a dynamic gateway), Iface the interface the gateway sits on.
type OvRoute struct {
	Network, Gateway, Via, Iface, Descr string
	Enabled                             bool
	Fate, Why                           string
}

// OvTunnel is one gif tunnel: Key and Dev the interface that carries it, the endpoints, the gateway that belongs to it, and whether it became `wan.ipv6.tunnel`
// (Mapped) or why not (Why). TunnelID and Username are the broker account read from the export's dynamic DNS list (never the password), zero when not read.
type OvTunnel struct {
	Key, Dev, Descr, ServerV4, ClientV6, ServerV6, Gateway string
	Mapped                                                 bool
	Why                                                    string
	TunnelID                                               int
	Username                                               string
}

// OvRow is a report line, for a part of the overview that has no table of its own.
type OvRow struct{ Level, Text string }

// OvInterface is one interface of the export. Role is "wan", "lan" (written as a zone), or "other" (a tunnel, an interface without a static IPv4 address).
type OvInterface struct {
	Key, Dev, Descr, Role string
	Zone                  string // the zone's name in gateway.yml for a LAN (R-MIG-14: ha.vip.zones is keyed by it)
	V4                    string // "10.0.0.1/24", "dhcp", or ""
	V6                    string
	VLAN                  string // "tag 20 on vtnet1", or ""
	Gateway               string
	DHCP                  string // the pool, when DHCP is served here
	Reservations          int
}

// OvVIP is one virtual address.
type OvVIP struct {
	Iface, Mode, Addr string
	VHID, AdvSkew     int
}

// OvGateway is one gateway of the export.
// Dynamic is a gateway without an address (DHCP or a tunnel: the address is learned); Uses says what dmzd does with it.
type OvGateway struct {
	Name, Addr, Iface string
	Dynamic           bool
	Uses              string
}

// OvDNS is the resolver.
type OvDNS struct {
	Enabled bool
	Hosts   int
}

// Overview reads the export again for the page; Convert already ran on the same text.
func overviewOf(c *conv) Overview {
	r := c.root
	o := Overview{Product: c.rep.Product, Hostname: r.Str("system/hostname"), DNS: OvDNS{Enabled: c.dnsEnabled(), Hosts: len(c.hostOverrides())}}
	for _, i := range c.ifaces {
		oi := OvInterface{Key: i.key, Dev: i.dev, Descr: i.descr, Gateway: i.gateway}
		switch {
		case i.key == "wan":
			oi.Role = "wan"
		case c.isGifDev(i.dev):
			oi.Role = "tunnel"
		case i.addr.IsValid() && !tunnelDev(i.dev):
			oi.Role = "lan"
			oi.Zone = zoneName(i)
		default:
			oi.Role = "other"
		}
		switch {
		case i.dhcp:
			oi.V4 = "dhcp"
		case i.addr.IsValid():
			oi.V4 = i.addr.String()
		}
		if i.v6.IsValid() {
			oi.V6 = i.v6.String()
		}
		if v, ok := c.vlans[i.dev]; ok {
			oi.VLAN = fmt.Sprintf("tag %d on %s", v.tag, v.parent)
		}
		if d := r.At("dhcpd/" + i.key); d != nil && (d.On("enable") || d.Flag("enable")) {
			oi.DHCP = d.Str("range/from") + " - " + d.Str("range/to")
			oi.Reservations = len(d.Children("staticmap"))
		}
		o.Interfaces = append(o.Interfaces, oi)
	}
	for _, v := range r.At("virtualip").Children("vip") {
		vh, _ := strconv.Atoi(v.Str("vhid"))
		sk, _ := strconv.Atoi(v.Str("advskew"))
		a := v.Str("subnet")
		if a2, err := netip.ParseAddr(a); err == nil {
			a = netip.PrefixFrom(a2, atoiOr(v.Str("subnet_bits"), a2.BitLen())).String()
		}
		o.VIPs = append(o.VIPs, OvVIP{Iface: v.Str("interface"), Mode: v.Str("mode"), Addr: a, VHID: vh, AdvSkew: sk})
		if v.Str("mode") == "carp" {
			o.HA = true
		}
	}
	for _, g := range c.gatewayItems() {
		name := g.Str("name")
		if name == "" {
			name = g.Str("gateway")
		}
		og := OvGateway{Name: name, Addr: g.Str("gateway"), Iface: g.Str("interface")}
		if _, err := netip.ParseAddr(og.Addr); err != nil {
			og.Addr, og.Dynamic = "", true
		}
		var uses []string
		if !og.Dynamic && og.Addr == c.wanGW {
			uses = append(uses, "the WAN's default gateway (wan.gateway)")
		}
		for _, t := range c.tunnels {
			if t.Key != "" && og.Iface == t.Key {
				uses = append(uses, "belongs to the HE tunnel: dmzd routes the tunnel itself, this gateway is not written")
			}
		}
		n := 0
		for _, rr := range c.routeRows {
			if rr.Gateway == name && name != "" {
				n++
			}
		}
		if n > 0 {
			uses = append(uses, fmt.Sprintf("named by %d static route(s)", n))
		}
		og.Uses = strings.Join(uses, "; ")
		o.Gateways = append(o.Gateways, og)
	}
	o.StaticRoutes = append(o.StaticRoutes, c.routeRows...)
	o.Tunnels = c.tunnels
	// routes of the OPNsense Routes plugin are counted and listed, and not read by the migrator
	for _, n := range r.At("OPNsense/Routes").Children("route") {
		row := c.routeRow(n)
		row.Fate, row.Why = "not migrated", "the OPNsense Routes plugin section is not read: add the route to `routes:` by hand"
		if !row.Enabled {
			row.Fate = "disabled"
		}
		o.StaticRoutes = append(o.StaticRoutes, row)
	}
	for _, it := range c.rep.Items {
		if it.Area == "bgp neighbor" {
			o.BGPNeighbors = append(o.BGPNeighbors, OvRow{Level: string(it.Level), Text: it.Text})
		}
	}
	o.Routes = len(r.At("staticroutes").Children("route")) + len(r.At("OPNsense/Routes").Children("route"))
	for _, p := range []string{"filter", "OPNsense/Firewall/Filter/rules"} {
		o.Rules += len(r.At(p).Children("rule"))
	}
	o.BGP = r.At("OPNsense/quagga") != nil && strings.Contains(strings.ToLower(r.Str("OPNsense/quagga/bgp/enabled")), "1")
	return o
}

// isGifDev is whether the device is the interface of a configured gif tunnel.
func (c *conv) isGifDev(dev string) bool {
	for _, t := range c.tunnels {
		if dev != "" && t.Dev == dev {
			return true
		}
	}
	return false
}

func atoiOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
