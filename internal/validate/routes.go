// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
)

// Static routes (schema v2; docs/dev/design/routing-nat-v2.md S1, Q-FEAT-5): a route to a network behind a router on a LAN zone.
//
//	schema_version: 2
//	routes:
//	  - to: 10.77.0.0/16       # a canonical IPv4 or IPv6 network, required
//	    via: 172.16.77.1       # the next hop, required; inside exactly one LAN zone (or named with zone)
//	    zone: lan0             # optional; default: the zone whose network holds via
//	    metric: 100            # optional, 1..65535
//	    name: core             # optional label (default: the to network)
var routeKeys = []string{"to", "via", "zone", "metric", "name"}

// routeZone is a LAN zone of a raw document: its name and the networks and addresses of this node on it.
type routeZone struct {
	name  string
	nets  []netip.Prefix
	addrs []netip.Addr
}

// listOf is the items of a YAML list, nil for anything else.
func listOf(v any) []any {
	l, _ := v.([]any)
	return l
}

// zoneOfDict reads one LAN zone the way the model names and addresses it (R-RT-1).
func zoneOfDict(l dict) routeZone {
	var name string
	if has(l, "link") {
		name = pystr(getd(l, "name", get(l, "link")))
	} else {
		name = pystr(getd(l, "name", "lan0"))
	}
	z := routeZone{name: name}
	addNet := func(v any) {
		if res := parseIface4(v); res.err == "" {
			z.nets = append(z.nets, res.v.net)
			z.addrs = append(z.addrs, res.v.ip)
		}
	}
	addNet(get(l, "address"))
	for _, s := range listOf(get(l, "secondary")) {
		addNet(s)
	}
	if v6, ok := get(l, "ipv6").(dict); ok {
		if res := parseNet6(get(v6, "prefix")); res.err == "" {
			z.nets = append(z.nets, res.v)
		}
		if res := parseIface6(get(v6, "address")); res.err == "" {
			z.addrs = append(z.addrs, res.v.ip)
		}
	}
	return z
}

// routeZones are the LAN zones of the document (one for `lan:` as a mapping, one per entry for a list).
func routeZones(cfg dict) []routeZone {
	if l, ok := get(cfg, "lan").([]any); ok {
		var out []routeZone
		for _, e := range l {
			if d, ok := e.(dict); ok {
				out = append(out, zoneOfDict(d))
			}
		}
		return out
	}
	if l, ok := get(cfg, "lan").(dict); ok {
		return []routeZone{zoneOfDict(l)}
	}
	return nil
}

// routeWANNets is the WAN's own network, for the overlap check of R-RT-1.
func routeWANNets(cfg dict) []netip.Prefix {
	w, ok := get(cfg, "wan").(dict)
	if !ok {
		return nil
	}
	var out []netip.Prefix
	for _, v := range append([]any{get(w, "address")}, listOf(get(w, "secondary"))...) {
		if res := parseIface4(v); res.err == "" {
			out = append(out, res.v.net)
		}
	}
	// R-RT-6: the IPv6 side of the WAN: a static address's network and the 6in4 tunnel's /64.
	if w6, ok := get(w, "ipv6").(dict); ok {
		if res := parseIface6(get(w6, "address")); res.err == "" {
			out = append(out, res.v.net)
		}
		if t, ok := get(w6, "tunnel").(dict); ok {
			if res := parseIface6(get(t, "client_ipv6")); res.err == "" {
				out = append(out, res.v.net)
			}
		}
	}
	return out
}

// routeNets are the destinations of the valid routes, which a port forward's `to` may name (R-RT-3).
func routeNets(cfg dict) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range listOf(get(cfg, "routes")) {
		if d, ok := e.(dict); ok {
			if p, msg := parseNetAny(pystrip(pystr(get(d, "to"))), true); msg == "" && hasStr(get(d, "to")) {
				out = append(out, p)
			}
		}
	}
	return out
}

// checkRoutes validates the `routes` section (R-RT-1, R-RT-4).
func checkRoutes(cfg dict) []string {
	rv, has := cfg.Get("routes")
	if !has {
		return nil
	}
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	if !isV2(cfg) {
		err("routes", "needs schema_version: 2")
	}
	list, isList := rv.([]any)
	if !isList {
		return append(errs, "routes: must be a list")
	}
	zones := routeZones(cfg)
	wan := routeWANNets(cfg)
	var done []netip.Prefix
	var doneZone []string // the zone each earlier route's next hop is in ("" when it has none)
	for i, e := range list {
		p := fmt.Sprintf("routes[%d]", i)
		d, ok := e.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if !inKeys(routeKeys, k) {
				err(p+"."+pystr(k), "unknown key")
			}
		}
		to, toOK := netip.Prefix{}, false
		if _, ok := get(d, "to").(string); !ok {
			err(p+".to", "required: a network such as 10.77.0.0/16")
		} else if net, msg := parseNetAny(pystrip(pystr(get(d, "to"))), true); msg != "" {
			err(p+".to", msg)
		} else {
			to, toOK = net, true
		}
		via, viaOK := netip.Addr{}, false
		if res := parseAddr(get(d, "via")); res.err != "" {
			err(p+".via", "required: the next hop's address, inside a LAN zone")
		} else {
			via, viaOK = res.v, true
		}
		if toOK && viaOK && via.Is4() != to.Addr().Is4() {
			err(p+".via", "must be the same address family as to")
		}
		if toOK {
			vz := ""
			if viaOK {
				vz = viaZoneName(via, zones)
			}
			for _, z := range zones {
				for _, n := range z.nets {
					if n.Overlaps(to) && n.Addr().Is4() == to.Addr().Is4() && !containsBehind(to, n, vz, z.name) {
						err(p+".to", fmt.Sprintf("%s overlaps the LAN zone %s", to, z.name))
					}
				}
			}
			for _, n := range wan {
				if n.Overlaps(to) && n.Addr().Is4() == to.Addr().Is4() {
					err(p+".to", fmt.Sprintf("%s overlaps the WAN network %s", to, n))
				}
			}
			for j, n := range done {
				if n == to {
					err(p+".to", fmt.Sprintf("duplicate of routes[%d]", j))
				} else if n.Overlaps(to) && n.Addr().Is4() == to.Addr().Is4() && (vz == "" || vz != doneZone[j]) {
					// Q-RT-2: a route may contain, or lie inside, another route behind the same zone (the longest prefix wins); behind two zones it is an error
					err(p+".to", fmt.Sprintf("%s overlaps routes[%d]", to, j))
				}
			}
			done = append(done, to)
			doneZone = append(doneZone, vz)
		}
		if viaOK {
			checkRouteVia(err, p, d, via, zones)
		}
		if v, ok := d.Get("metric"); ok {
			if n, isInt := v.(int64); !isInt || n < 1 || n > 65535 {
				err(p+".metric", "must be an integer from 1 to 65535")
			}
		}
		if v, ok := d.Get("name"); ok {
			if s, isStr := v.(string); !isStr || s == "" {
				err(p+".name", "must be a non-empty string")
			}
		}
	}
	return errs
}

// viaZoneName is the zone whose network holds the next hop ("" when none does or several do: checkRouteVia reports that).
func viaZoneName(via netip.Addr, zones []routeZone) string {
	name := ""
	for _, z := range zones {
		for _, n := range z.nets {
			if n.Addr().Is4() == via.Is4() && n.Contains(via) {
				if name != "" && name != z.name {
					return ""
				}
				name = z.name
			}
		}
	}
	return name
}

// containsBehind is Q-RT-2: a route destination that strictly contains a zone's network is no overlap when the route's next hop is in that same zone (the connected
// network is more specific, so the kernel sends the zone's own addresses on the LAN, and the rest of the supernet through the gateway). A destination equal to the
// zone's network or inside it is always an overlap.
func containsBehind(to, zoneNet netip.Prefix, viaZone, zone string) bool {
	return viaZone != "" && viaZone == zone && to.Bits() < zoneNet.Bits()
}

// checkRouteVia checks the next hop: inside the named zone, or else exactly one zone, and not one of this node's addresses (R-RT-1).
func checkRouteVia(err func(string, string), p string, d dict, via netip.Addr, zones []routeZone) {
	var in []routeZone
	for _, z := range zones {
		for _, n := range z.nets {
			if n.Addr().Is4() == via.Is4() && n.Contains(via) {
				in = append(in, z)
				break
			}
		}
	}
	if zv, has := d.Get("zone"); has {
		zn, named := zv.(string)
		var z *routeZone
		for i := range zones {
			if named && zones[i].name == zn {
				z = &zones[i]
			}
		}
		if z == nil {
			err(p+".zone", "no LAN zone "+pystr(zv))
			return
		}
		if !containsZone(in, z.name) {
			err(p+".via", via.String()+" is not inside the LAN zone "+z.name)
			return
		}
		in = []routeZone{*z}
	} else if len(in) == 0 {
		err(p+".via", via.String()+" is not inside a directly attached LAN zone")
		return
	} else if len(in) > 1 {
		err(p+".via", via.String()+" is inside several LAN zones; name one with zone")
		return
	}
	for _, a := range in[0].addrs {
		if a == via {
			err(p+".via", "is this node's own address")
		}
	}
}

func hasStr(v any) bool { _, ok := v.(string); return ok }

func containsZone(zs []routeZone, name string) bool {
	for _, z := range zs {
		if z.name == name {
			return true
		}
	}
	return false
}
