// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// Networks behind a router on a LAN zone, read from the export's outbound NAT (R-MIG-23). A *Sense box translates a network it reaches through a
// router it learns routes from (BGP) without a static route for it; dmzd needs that network declared under the zone's `remote_networks` (R-NAT-7,
// R-CFG-53) before a SNAT may name it.

// bgpZone is the LAN zone that holds every enabled IPv4 BGP neighbour of the export, or "" when BGP is off, there is no neighbour, or the
// neighbours are not all on one zone: the routes BGP learns come through that zone's routers (R-MIG-23).
func (c *conv) bgpZone() string {
	b := c.root.At("OPNsense/quagga/bgp")
	if b == nil || !b.On("enabled") || !c.root.On("OPNsense/quagga/general/enabled") {
		return ""
	}
	zone := ""
	for _, n := range b.At("neighbors").Children("neighbor") {
		if !n.On("enabled") {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(n.Str("address")))
		if err != nil || !a.Is4() {
			continue
		}
		z := ""
		for _, zn := range c.zones {
			for _, p := range zn.nets {
				if p.Contains(a) {
					z = zn.name
				}
			}
		}
		if z == "" || (zone != "" && z != zone) {
			return ""
		}
		zone = z
	}
	return zone
}

// vpnNets are the tunnel networks the export's VPNs hand out (OpenVPN, WireGuard, IPsec pools), enabled or not: such a network is reached through
// the tunnel, never through a router on a zone, so it is never written as a remote network (R-MIG-23).
func (c *conv) vpnNets() []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			if p, err := netip.ParsePrefix(strings.TrimSpace(f)); err == nil && p.Addr().Is4() {
				out = append(out, p.Masked())
			}
		}
	}
	for _, sec := range []string{"openvpn-server", "openvpn-client"} {
		for _, n := range c.root.At("openvpn").Children(sec) {
			add(n.Str("tunnel_network"))
		}
	}
	for _, n := range c.root.At("OPNsense/OpenVPN/Instances").Children("Instance") {
		add(n.Str("server"))
	}
	for _, n := range c.root.At("OPNsense/wireguard/server/servers").Children("server") {
		add(n.Str("tunneladdress"))
	}
	for _, n := range c.root.At("OPNsense/wireguard/client/clients").Children("client") {
		add(n.Str("tunneladdress"))
	}
	for _, n := range c.root.At("OPNsense/Swanctl/Pools").Children("Pool") {
		add(n.Str("addrs"))
	}
	return out
}

// remoteZoneFor is the zone a SNAT source outside every LAN network and mapped route is written under as a remote network, or "" with the reason
// it is not (R-MIG-23). It writes nothing: the rule commits its sources only when the whole rule maps (commitRemote).
func (c *conv) remoteZoneFor(s netip.Prefix) (zone, why string) {
	for _, v := range c.remoteVPN {
		if v.Overlaps(s) {
			return "", "the source " + s.String() + " is a VPN tunnel network of the export (" + v.String() + "): not migrated"
		}
	}
	for _, l := range append(append([]netip.Prefix{}, c.lanNets...), c.routeNets...) {
		if l.Overlaps(s) {
			return "", "the source " + s.String() + " overlaps " + l.String() + " but is not inside it: not migrated"
		}
	}
	for _, r := range c.remoteAll() {
		if r.Overlaps(s) && !(r.Bits() <= s.Bits() && r.Contains(s.Addr())) {
			return "", "the source " + s.String() + " overlaps the remote network " + r.String() + " written for another rule: not migrated"
		}
	}
	if c.remoteBGPZone == "" {
		return "", "the source " + s.String() + " is not inside a LAN network or a migrated route, and the export has no BGP neighbours on one LAN zone " +
			"that would reach it: add it to `remote_networks` of the zone whose router reaches it (R-NAT-7)"
	}
	return c.remoteBGPZone, ""
}

func (c *conv) remoteAll() []netip.Prefix {
	var out []netip.Prefix
	for _, z := range c.remoteOrder {
		out = append(out, c.remote[z]...)
	}
	return out
}

// commitRemote records a SNAT source as a remote network of its zone, once; a source inside one already written adds nothing.
func (c *conv) commitRemote(zone string, s netip.Prefix, descr string) {
	for _, r := range c.remoteAll() {
		if r.Bits() <= s.Bits() && r.Contains(s.Addr()) {
			return
		}
	}
	if c.remote == nil {
		c.remote = map[string][]netip.Prefix{}
	}
	if len(c.remote[zone]) == 0 {
		c.remoteOrder = append(c.remoteOrder, zone)
	}
	c.remote[zone] = append(c.remote[zone], s)
	shown := zone // the zone's name in the file (R-MIG-13), not the *Sense description
	for _, i := range c.ifaces {
		if zoneName(i) == zone && c.ifNames[i.key] != "" {
			shown = c.ifNames[i.key]
		}
	}
	c.rep.add(Review, "remote network", "%s (source of outbound NAT %q) is inside no LAN network or static route: written under `remote_networks` of zone `%s`, "+
		"the zone of the export's BGP neighbours, which announce it; check that its router is on that zone (R-NAT-7)", s, descr, shown)
}

// withRemote writes each zone's remote networks into the zone maps already in out (the SNAT rules that need them are read after the zones).
func (c *conv) withRemote(out pyyaml.Map, lans []pyyaml.Map, lanIfs []*iface) pyyaml.Map {
	if len(c.remote) == 0 {
		return out
	}
	for k, i := range lanIfs {
		if nets := c.remote[zoneName(i)]; len(nets) > 0 {
			l := make([]any, len(nets))
			for j, p := range nets {
				l[j] = p.String()
			}
			lans[k] = append(lans[k], pyyaml.KV{K: "remote_networks", V: l})
		}
	}
	for j := range out {
		if out[j].K != "lan" {
			continue
		}
		if len(lans) == 1 {
			out[j].V = lans[0]
		} else {
			l := make([]any, len(lans))
			for i := range lans {
				l[i] = lans[i]
			}
			out[j].V = l
		}
	}
	return out
}
