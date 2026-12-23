// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"strings"
)

// MaxRelaySubnets is the most relay subnets one document may carry (R-VAL-442): Kea reads them all at start and the route table grows with them.
const MaxRelaySubnets = 4096

// Relay subnets (schema v2, Q-DHCP-2, R-DHCP-10, R-VAL-442):
//
//	lan:
//	  - name: lan0
//	    dhcp:
//	      relay_subnets:
//	        - subnet: 10.200.1.0/24      # required, canonical IPv4 network, /8 to /30, outside 0/8, 127/8, 169.254/16 and 224/4
//	          range: 10.200.1.10 - 10.200.1.250   # required, inside subnet
//	          via: 192.168.17.9          # required: the relay's address on this zone's network, the next hop of the route back
//	          gateway: 10.200.1.1        # optional: the router handed to clients; default the subnet's first address
//	          options: {dns_servers: [...], ntp_servers: [...], domain: remote.example}
var relayKeys = []string{"subnet", "range", "via", "gateway", "options"}
var relayOptionKeys = []string{"dns_servers", "ntp_servers", "domain"}

// relayZone is one LAN zone of the raw document with the path prefix its errors carry (`lan` or `lan[i]`).
type relayZone struct {
	path string
	d    dict
}

func relayZones(cfg dict) []relayZone {
	switch l := get(cfg, "lan").(type) {
	case []any:
		var out []relayZone
		for i, e := range l {
			if d, ok := e.(dict); ok {
				out = append(out, relayZone{fmt.Sprintf("lan[%d]", i), d})
			}
		}
		return out
	case dict:
		return []relayZone{{"lan", l}}
	}
	return nil
}

// relaySubnetOK says what is wrong with a relay subnet's address range, "" when nothing: a unicast network the box could be asked to route.
func relaySubnetOK(p netip.Prefix) string {
	a := p.Addr()
	switch {
	case p.Bits() < 8 || p.Bits() > 30:
		return "the prefix length must be from 8 to 30"
	case a.IsUnspecified() || a.As4()[0] == 0:
		return "must not be in 0.0.0.0/8"
	case a.IsLoopback():
		return "must not be in 127.0.0.0/8"
	case a.IsLinkLocalUnicast():
		return "must not be in 169.254.0.0/16"
	case a.As4()[0] >= 224:
		return "must be a unicast network (not multicast or reserved)"
	}
	return ""
}

// otherNets are the networks of the document a relay subnet may not overlap, outside the zones: the WAN, the HA addresses (R-VAL-442).
func relayOtherNets(cfg dict) []claim {
	var out []claim
	add := func(label string, v any) {
		if res := parseIface4(v); res.err == "" {
			out = append(out, claim{label, res.v.net})
		}
	}
	if w, ok := get(cfg, "wan").(dict); ok {
		add("wan.address", get(w, "address"))
		for _, s := range listOf(get(w, "secondary")) {
			add("wan.secondary", s)
		}
	}
	if ha, ok := get(cfg, "ha").(dict); ok && truthy(get(ha, "enabled")) {
		if i, ok := get(ha, "interface").(dict); ok {
			add("ha.interface.address", get(i, "address"))
		}
		if v, ok := get(ha, "vip").(dict); ok {
			add("ha.vip.wan", get(v, "wan"))
			add("ha.vip.lan", get(v, "lan"))
		}
		if w, ok := get(ha, "wan").(dict); ok {
			add("ha.wan.underlay_address", get(w, "underlay_address"))
		}
	}
	return out
}

// checkRelaySubnets validates every zone's lan.dhcp.relay_subnets (R-VAL-442, R-DHCP-10, R-DHCP-11).
// R-CFG-52: lan[].dhcp.relay_subnets (schema 2)
func checkRelaySubnets(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	zones := relayZones(cfg)
	total := 0
	for _, z := range zones {
		if dh, ok := get(z.d, "dhcp").(dict); ok && has(dh, "relay_subnets") {
			if l, ok := get(dh, "relay_subnets").([]any); ok {
				total += len(l)
			}
		}
	}
	if total > MaxRelaySubnets {
		err("lan.dhcp.relay_subnets", fmt.Sprintf("%d relay subnets in all, at most %d (R-VAL-442)", total, MaxRelaySubnets))
	}
	var claims []claim // zone networks, WAN, HA and declared routes
	for _, z := range zones {
		rz := zoneOfDict(z.d)
		for _, n := range rz.nets {
			if n.Addr().Is4() {
				claims = append(claims, claim{"the LAN zone " + rz.name, n})
			}
		}
	}
	for _, c := range relayOtherNets(cfg) {
		claims = append(claims, claim{c.label + " network", c.net})
	}
	for i, e := range listOf(get(cfg, "routes")) {
		if d, ok := e.(dict); ok {
			if p, msg := parseNetAny(pystrip(pystr(get(d, "to"))), true); msg == "" && hasStr(get(d, "to")) && p.Addr().Is4() {
				claims = append(claims, claim{fmt.Sprintf("routes[%d]", i), p})
			}
		}
	}
	v2 := isV2(cfg)
	for _, z := range zones {
		dh, ok := get(z.d, "dhcp").(dict)
		if !ok || !has(dh, "relay_subnets") {
			continue
		}
		base := z.path + ".dhcp.relay_subnets"
		if !v2 {
			err(base, "needs schema_version: 2 (R-DHCP-10)")
			continue
		}
		if !truthy(getd(dh, "enabled", true)) {
			err(base, "needs lan.dhcp.enabled (a relay subnet is served by Kea like the zone)")
			continue
		}
		list, ok := get(dh, "relay_subnets").([]any)
		if !ok || len(list) == 0 {
			err(base, "must be a non-empty list of mappings")
			continue
		}
		rz := zoneOfDict(z.d)
		var vip netip.Addr
		if ha, ok := get(cfg, "ha").(dict); ok && truthy(get(ha, "enabled")) {
			if v, ok := get(ha, "vip").(dict); ok {
				if res := parseIface4(get(v, "lan")); res.err == "" {
					vip = res.v.ip
				}
			}
		}
		for i, e := range list {
			p := fmt.Sprintf("%s[%d]", base, i)
			d, ok := e.(dict)
			if !ok {
				err(p, "must be a mapping")
				continue
			}
			for _, k := range d.Keys() {
				if !inKeys(relayKeys, k) {
					err(p+"."+pystr(k), "unknown key")
				}
			}
			net, netOK := netip.Prefix{}, false
			if _, isStr := get(d, "subnet").(string); !isStr {
				err(p+".subnet", "required: a network such as 10.200.1.0/24")
			} else if res := parseNet4(get(d, "subnet")); res.err != "" {
				err(p+".subnet", res.err)
			} else if msg := relaySubnetOK(res.v); msg != "" {
				err(p+".subnet", fmt.Sprintf("%s: %s", res.v, msg))
			} else {
				net, netOK = res.v, true
			}
			if netOK {
				for _, c := range claims {
					if strings.HasPrefix(c.label, "routes[") {
						// Q-DHCP-7: a route and a relay subnet are not checked against each other; the same prefix twice is one destination
						// with two next hops, which networkd cannot hold
						if c.net == net {
							err(p+".subnet", fmt.Sprintf("%s is also the destination of %s: one of the two routes must go", net, c.label))
						}
						continue
					}
					if c.net.Overlaps(net) {
						err(p+".subnet", fmt.Sprintf("%s overlaps %s (%s)", net, c.label, c.net))
					}
				}
				claims = append(claims, claim{fmt.Sprintf("%s[%d]", base, i), net})
			}
			var lo, hi netip.Addr
			rangeOK := false
			if !truthy(get(d, "range")) {
				err(p+".range", "required: \"<first> - <last>\" inside the subnet")
			} else if rg, ok := chk2(err, p+".range", parseRange(get(d, "range"))); ok {
				lo, hi = rg.lo, rg.hi
				switch {
				case netOK && (!net.Contains(lo) || !net.Contains(hi)):
					err(p+".range", fmt.Sprintf("%s - %s is outside %s", lo, hi, net))
				case netOK && (lo == net.Addr() || hi == lastAddr(net)):
					err(p+".range", "includes the network/broadcast address")
				default:
					rangeOK = true
				}
			}
			gw := netip.Addr{}
			if netOK {
				gw = net.Addr().Next()
			}
			gwNamed := has(d, "gateway")
			if gwNamed {
				gw = netip.Addr{}
				if a, ok := chk2(err, p+".gateway", parseIP4(get(d, "gateway"))); ok {
					gw = a
					if netOK && !net.Contains(a) {
						err(p+".gateway", fmt.Sprintf("%s is outside %s", a, net))
						gw = netip.Addr{}
					} else if netOK && (a == net.Addr() || a == lastAddr(net)) {
						err(p+".gateway", a.String()+" is the network/broadcast address")
						gw = netip.Addr{}
					}
				}
			}
			if gw.IsValid() && rangeOK && lo.Compare(gw) <= 0 && gw.Compare(hi) <= 0 {
				if gwNamed {
					err(p+".gateway", fmt.Sprintf("%s is inside the range (clients would be handed the router's own address)", gw))
				} else {
					err(p+".range", fmt.Sprintf("contains %s, the default gateway (the subnet's first address): name a gateway or move the range", gw))
				}
			}
			if !has(d, "via") {
				err(p+".via", "required: the relay's address on the zone's network, the next hop of the route back to the subnet")
			} else if a, ok := chk2(err, p+".via", parseIP4(get(d, "via"))); ok {
				in := false
				for _, n := range rz.nets {
					if n.Addr().Is4() && n.Contains(a) {
						in = true
					}
				}
				switch {
				case !in:
					err(p+".via", a.String()+" is not inside the LAN zone "+rz.name)
				case a == vip:
					err(p+".via", "is this node's own address")
				default:
					for _, own := range rz.addrs {
						if own == a {
							err(p+".via", "is this node's own address")
						}
					}
				}
			}
			if o, given := d.Get("options"); given {
				od, ok := o.(dict)
				if !ok {
					err(p+".options", "must be a mapping")
					continue
				}
				for _, k := range od.Keys() {
					if !inKeys(relayOptionKeys, k) {
						err(p+".options."+pystr(k), "unknown key")
					}
				}
				for _, k := range []string{"dns_servers", "ntp_servers"} {
					if !has(od, k) {
						continue
					}
					l, ok := get(od, k).([]any)
					if !ok || len(l) == 0 {
						err(p+".options."+k, "must be a non-empty list of IPv4 addresses")
						continue
					}
					for j, a := range l {
						chk2(err, fmt.Sprintf("%s.options.%s[%d]", p, k, j), parseIP4(a))
					}
				}
				if has(od, "domain") {
					if s, ok := get(od, "domain").(string); !ok || s == "" || !matchStr(reDomain, s) {
						err(p+".options.domain", "must be a domain name (lower case letters, digits, hyphens and dots)")
					}
				}
			}
		}
	}
	return errs
}

// chk2 is chk for the section checks that collect into an error function.
func chk2[T any](err func(string, string), path string, res result[T]) (T, bool) {
	if res.err != "" {
		err(path, res.err)
		var zero T
		return zero, false
	}
	return res.v, true
}

// relayNet is a zone's relay subnet as far as its reservations need it (R-VAL-453): the network and the gateway handed to clients.
type relayNet struct {
	net netip.Prefix
	gw  netip.Addr
}

// relayReservationNets reads the relay subnets of one zone's dhcp section; entries that do not parse are skipped (R-VAL-442 reports them).
func relayReservationNets(dhcp dict) []relayNet {
	var out []relayNet
	for _, e := range listOf(get(dhcp, "relay_subnets")) {
		d, ok := e.(dict)
		if !ok {
			continue
		}
		res := parseNet4(get(d, "subnet"))
		if res.err != "" {
			continue
		}
		rn := relayNet{net: res.v, gw: res.v.Addr().Next()}
		if has(d, "gateway") {
			rn.gw = netip.Addr{}
			if g := parseIP4(get(d, "gateway")); g.err == "" {
				rn.gw = g.v
			}
		}
		out = append(out, rn)
	}
	return out
}

// relayFor is the relay subnet that holds ip, if any.
func relayFor(rels []relayNet, ip netip.Addr) (relayNet, bool) {
	for _, rn := range rels {
		if rn.net.Contains(ip) {
			return rn, true
		}
	}
	return relayNet{}, false
}
