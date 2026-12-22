// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
)

// Internal BGP (R-RTG-5, R-RTG-6, Q-RTG-1):
//
//	routing:
//	  bgp:
//	    enabled: true
//	    asn: 64512
//	    standby_prepend: 2        # HA only: AS-path prepends on the standby (default 2)
//	    neighbors:
//	      - name: core0
//	        address: 192.0.2.2
//	        asn: 64513
//	        source: lan0              # an IPv4 address of this node or a LAN zone name (BIRD "local")
//	        multihop: 2               # optional, 1 to 255
//	        via: lan0                 # where the session's packets arrive (a LAN zone or wan): required when the address is on no attached network, else derived
//	        connect_only: true        # this node always opens the session; nothing is admitted inbound (alternative to via)
//	        next_hop_self: true
//	        default_originate: true
//	        import: bgp-in            # a routing.filters name; default: the guards only (no default route, no martian, no network of this box)
//	        max_prefixes: 1000        # accepted prefixes before the session restarts (R-RTG-13); default 1000
//	        allow_default: true       # the neighbor may announce 0.0.0.0/0 (R-RTG-12); default: refused
//	        export: bgp-out           # a filter name, or:
//	        redistribute: [connected] # connected and static; not together with export; the alias of announce
//	        accept: [10.20.0.0/16, branch-lans]   # R-RTG-16: prefixes, routing.prefix_sets names, any or none; inside the zone's remote_networks
//	        announce: [connected, 10.30.0.0/16]   # prefixes, prefix_sets names, any, none, connected, static, learned (the declared re-export)
//
// A neighbor with neither export nor redistribute exports nothing (design B11, default deny). No key carries a secret; neighbor
// authentication is not built.
var (
	bgpKeys         = []string{"enabled", "asn", "standby_prepend", "neighbors"}
	bgpNeighborKeys = []string{"name", "address", "asn", "source", "multihop", "via", "connect_only", "next_hop_self", "default_originate", "import", "export", "redistribute", "max_prefixes", "allow_default", "accept", "announce"}
	bgpRedistribute = []string{"connected", "static"}
)

// isIP4Text reports whether s is the text of an IPv4 address.
func isIP4Text(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.String() == s
}

// checkFilterRange validates ge and le of a filter rule (R-RTG-6): integers of a prefix length, ge not above le, both needing match, and the
// prefix's own length not above ge (BIRD's net ~ [P{ge,le}] needs len <= ge <= le <= 32).
func checkFilterRange(err rtgErr, p string, rd dict, hasMatch bool) {
	var ge, le int64 = -1, -1
	for _, k := range []string{"ge", "le"} {
		v, ok := rd.Get(k)
		if !ok {
			continue
		}
		n, isInt := v.(int64)
		switch {
		case !isInt || n < 0 || n > 32:
			err(p+"."+k, "must be a prefix length from 0 to 32")
			continue
		case !hasMatch:
			err(p+"."+k, "needs match")
			continue
		}
		if k == "ge" {
			ge = n
		} else {
			le = n
		}
	}
	if ge >= 0 && le >= 0 && ge > le {
		err(p+".ge", "must not be above le")
	}
	if _, has := rd.Get("or_longer"); has && (ge >= 0 || le >= 0) && truthy(get(rd, "or_longer")) {
		err(p+".or_longer", "is not used together with ge or le: give the range")
	}
	if hasStr(get(rd, "match")) {
		if net, msg := parseNetAny(pystrip(pystr(get(rd, "match"))), true); msg == "" {
			bits := int64(net.Bits())
			if ge >= 0 && ge < bits {
				err(p+".ge", fmt.Sprintf("must not be below the prefix length %d of match", bits))
			}
			if le >= 0 && le < bits {
				err(p+".le", fmt.Sprintf("must not be below the prefix length %d of match", bits))
			}
		}
	}
}

// checkBGP validates routing.bgp (R-RTG-5).
func checkBGP(cfg, d dict, err rtgErr, filters map[string]dict) {
	v, ok := d.Get("bgp")
	if !ok {
		return
	}
	b, isD := v.(dict)
	if !isD {
		err("routing.bgp", "must be a mapping")
		return
	}
	rtgUnknown(err, "routing.bgp", b, bgpKeys)
	if e, ok := b.Get("enabled"); ok && !isBool(e) {
		err("routing.bgp.enabled", "must be true or false")
	}
	if !truthy(get(b, "enabled")) {
		return
	}
	ha := false
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		ha = true // R-RTG-8: both nodes speak BGP, the standby is made less preferred
	}
	rtgInt(err, "routing.bgp", b, "standby_prepend", 0, 10)
	if _, has := b.Get("standby_prepend"); has && !ha {
		err("routing.bgp.standby_prepend", "needs ha.enabled: it is the preference of the standby node")
	}
	if _, has := b.Get("asn"); !has {
		err("routing.bgp.asn", "required: the local AS number, 1 to 4294967295")
	}
	rtgInt(err, "routing.bgp", b, "asn", 1, 4294967295)
	list, isList := getd(b, "neighbors", []any{}).([]any)
	if !isList {
		err("routing.bgp.neighbors", "must be a list")
		return
	}
	if len(list) == 0 {
		err("routing.bgp.neighbors", "required when bgp is enabled: at least one neighbor")
	}
	zones := map[string]bool{}
	for _, l := range lanDicts(cfg) {
		zones[zoneOfDict(l).name] = true
	}
	attached := bgpAttached(cfg)
	sets := prefixSetsOf(d)
	names, idents, addrs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, e := range list {
		p := fmt.Sprintf("routing.bgp.neighbors[%d]", i)
		nd, isD := e.(dict)
		if !isD {
			err(p, "must be a mapping")
			continue
		}
		rtgUnknown(err, p, nd, bgpNeighborKeys)
		name, isStr := get(nd, "name").(string)
		switch {
		case !isStr || !routingNameRe.MatchString(name):
			err(p+".name", "required: letters, digits, '_' and '-'")
		case names[name]:
			err(p+".name", "duplicate neighbor name "+name)
		case idents[birdIdentOf(name)]:
			err(p+".name", "clashes with another neighbor once '-' is read as '_' (the BIRD symbol)")
		default:
			names[name] = true
			idents[birdIdentOf(name)] = true
		}
		if res := parseAddr(get(nd, "address")); !has(nd, "address") || res.err != "" || !res.v.Is4() {
			err(p+".address", "required: the neighbor's IPv4 address")
		} else if addrs[res.v.String()] {
			err(p+".address", "another neighbor has this address")
		} else {
			addrs[res.v.String()] = true
		}
		if _, has := nd.Get("asn"); !has {
			err(p+".asn", "required: the neighbor's AS number, 1 to 4294967295")
		}
		rtgInt(err, p, nd, "asn", 1, 4294967295)
		rtgInt(err, p, nd, "multihop", 1, 255)
		rtgInt(err, p, nd, "max_prefixes", 1, 1000000) // R-RTG-13
		checkBGPAdmission(err, p, nd, attached, zones)
		if sv, ok := nd.Get("source"); ok {
			s, isS := sv.(string)
			if !isS || (!isIP4Text(s) && !zonesHas(zones, s) && !ifaceHasIP4(cfg, s)) {
				err(p+".source", "must be an IPv4 address of this node, the name of a LAN zone, or the name of an interface with an IPv4 address (a dummy loopback, Q-NET-12)")
			}
		}
		for _, k := range []string{"next_hop_self", "default_originate", "allow_default"} {
			if bv, ok := nd.Get(k); ok && !isBool(bv) {
				err(p+"."+k, "must be true or false")
			}
		}
		for _, k := range []string{"import", "export"} {
			fv, ok := nd.Get(k)
			if !ok {
				continue
			}
			fname, isS := fv.(string)
			fd, known := filters[fname]
			if !isS || !known {
				err(p+"."+k, "no filter named "+pystr(fv))
				continue
			}
			checkBGPFilter(err, p+"."+k, fd, ha)
		}
		checkBGPAcceptAnnounce(cfg, err, p, nd, sets, attached)
		if rv, ok := nd.Get("redistribute"); ok {
			rl, isL := rv.([]any)
			if !isL {
				err(p+".redistribute", "must be a list of connected and static")
			}
			for j, x := range rl {
				if !inStrings(bgpRedistribute, x) {
					err(fmt.Sprintf("%s.redistribute[%d]", p, j), "must be connected or static")
				}
			}
			if _, has := nd.Get("export"); has {
				err(p+".redistribute", "is not given together with export: the export filter says what is announced")
			}
		}
	}
}

func zonesHas(zones map[string]bool, name string) bool { _, ok := zones[name]; return ok }

// checkBGPFilter refuses what a BGP neighbor's filter cannot say: an IPv6 prefix (the session is IPv4) and next_hop vip without HA.
func checkBGPFilter(err rtgErr, p string, fd dict, ha bool) {
	rules, _ := getd(fd, "rules", []any{}).([]any)
	for j, re := range rules {
		rd, _ := re.(dict)
		rp := fmt.Sprintf("%s.rules[%d]", p, j)
		if hasStr(get(rd, "match")) {
			if net, msg := parseNetAny(pystrip(pystr(get(rd, "match"))), true); msg == "" && !net.Addr().Is4() {
				err(rp+".match", "is not an IPv4 prefix: BGP neighbors are IPv4")
			}
		}
		if sd, ok := get(rd, "set").(dict); ok && get(sd, "next_hop") == "vip" && !ha {
			err(rp+".set.next_hop", "vip needs ha.enabled")
		}
	}
}

// bgpAttach is where an address lives: the zone (or "wan") whose network holds it, "" when none does.
type bgpAttach func(netip.Addr) string

// bgpAttached lists the directly attached networks the firewall can derive a BGP admit rule from: every LAN zone's networks and the WAN's address network (Q-RTG-2).
func bgpAttached(cfg dict) bgpAttach {
	type nz struct {
		name string
		net  netip.Prefix
	}
	var all []nz
	for _, l := range lanDicts(cfg) {
		z := zoneOfDict(l)
		for _, n := range z.nets {
			all = append(all, nz{z.name, n})
		}
	}
	if w, ok := get(cfg, "wan").(dict); ok {
		if res := parseIface4(get(w, "address")); res.err == "" {
			all = append(all, nz{"wan", res.v.net})
		}
	}
	return func(a netip.Addr) string {
		for _, e := range all {
			if e.net.Contains(a) {
				return e.name
			}
		}
		return ""
	}
}

// checkBGPAdmission is Q-RTG-2 option A: the firewall must be able to admit the neighbor's session, so a neighbor on no attached network says where its packets arrive
// (`via`) or that this node always opens the session (`connect_only`); a neighbor on an attached network has the rule derived from its address and needs neither.
func checkBGPAdmission(err rtgErr, p string, nd dict, attached bgpAttach, zones map[string]bool) {
	via, hasVia := nd.Get("via")
	co, hasCO := nd.Get("connect_only")
	if hasCO && !isBool(co) {
		err(p+".connect_only", "must be true or false")
		hasCO = false
	}
	connectOnly := hasCO && co == true
	if hasVia {
		vs, isS := via.(string)
		if !isS || (vs != "wan" && !zonesHas(zones, vs)) {
			err(p+".via", "must be the name of a LAN zone or wan: the interface the neighbor's packets arrive on")
			hasVia = false
		}
	}
	if hasVia && connectOnly {
		err(p+".via", "is not given together with connect_only: via says where the session is admitted, connect_only that nothing is")
		return
	}
	res := parseAddr(get(nd, "address"))
	if res.err != "" || !res.v.Is4() {
		return // the address error is reported on its own
	}
	where := attached(res.v)
	switch {
	case where != "" && hasVia:
		err(p+".via", "is not needed: the neighbor is on "+where+" and the firewall rule is derived from its address")
	case where == "" && !hasVia && !connectOnly:
		err(p, "the firewall cannot admit this neighbor: its address is on no attached network (a LAN zone or the WAN), so nothing says where its packets arrive. "+
			"Give `via: <zone|wan>` (the interface its session arrives on), or `connect_only: true` if this node always opens the session and nothing is admitted inbound")
	}
}

// ifaceHasIP4 is whether `interfaces` (R-NET-17) has an entry of this name with an IPv4 address: a BGP neighbour may source from it (Q-NET-12).
func ifaceHasIP4(cfg dict, name string) bool {
	for _, e := range listOf(get(cfg, "interfaces")) {
		d, ok := e.(dict)
		if !ok || pystr(get(d, "name")) != name {
			continue
		}
		for _, a := range listOf(get(d, "addresses")) {
			if parseIface4(a).err == "" {
				return true
			}
		}
	}
	return false
}
