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
}

// OvInterface is one interface of the export. Role is "wan", "lan" (written as a zone), or "other" (a tunnel, an interface without a static IPv4 address).
type OvInterface struct {
	Key, Dev, Descr, Role string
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
type OvGateway struct{ Name, Addr, Iface string }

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
		case i.addr.IsValid() && !tunnelDev(i.dev):
			oi.Role = "lan"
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
		o.Gateways = append(o.Gateways, OvGateway{Name: name, Addr: g.Str("gateway"), Iface: g.Str("interface")})
	}
	o.Routes = len(r.At("staticroutes").Children("route")) + len(r.At("OPNsense/Routes").Children("route"))
	for _, p := range []string{"filter", "OPNsense/Firewall/Filter/rules"} {
		o.Rules += len(r.At(p).Children("rule"))
	}
	o.BGP = r.At("OPNsense/quagga") != nil && strings.Contains(strings.ToLower(r.Str("OPNsense/quagga/bgp/enabled")), "1")
	return o
}

func atoiOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
