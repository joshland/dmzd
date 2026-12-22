// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"strings"
)

// interfaceKeys is the closed key set of an `interfaces` entry (R-NET-17).
var interfaceKeys = []string{"name", "kind", "match", "link", "addresses", "routes"}

const (
	maxIfAddresses = 8
	maxIfRoutes    = 16
)

// checkInterfaces validates `interfaces`, the plain interfaces of R-NET-17 (Q-NET-11 A): NICs with addresses and no role. It reads the rest of the
// document itself, as checkUplinks does, and refuses a NIC, a name or a network another role (uplinks included) already holds.
func checkInterfaces(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	v, present := cfg.Get("interfaces")
	if !present {
		return nil
	}
	if !isV2(cfg) {
		err("interfaces", "needs schema_version: 2 (Q-NET-11)")
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return append(errs, "interfaces: must be a non-empty list of interfaces with addresses (R-NET-17)")
	}
	names, macs, claims, linkOnly := otherInterfaces(cfg)
	var zones []claim
	for _, c := range claims {
		if strings.HasPrefix(c.label, "lan[") {
			zones = append(zones, c)
		}
	}
	for i, e := range listOf(get(cfg, "uplinks")) { // R-MWAN-1: an uplink's NIC, name and network are held too
		d, ok := e.(dict)
		if !ok {
			continue
		}
		label := fmt.Sprintf("uplinks[%d]", i)
		if has(d, "link") {
			names[pystr(get(d, "link"))] = label
		} else if n, ok := get(d, "name").(string); ok {
			names[n] = label
		}
		if m, ok := get(d, "match").(dict); ok && has(m, "mac") {
			if res := normMAC(get(m, "mac")); res.err == "" {
				macs[res.v] = label
			}
		}
		if res := parseIface4(get(d, "address")); res.err == "" {
			claims = append(claims, claim{label, res.v.net})
		}
	}
	for i, e := range list {
		p := fmt.Sprintf("interfaces[%d]", i)
		d, ok := e.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if !inKeys(interfaceKeys, k) {
				err(p+"."+pystr(k), "unknown key")
			}
		}
		dummy := false // Q-NET-12: `kind: dummy` is a device dmzd creates (a loopback address); it has no NIC
		if kv, ok := d.Get("kind"); ok {
			if pystr(kv) != "dummy" || nonstr(kv) {
				err(p+".kind", "must be dummy (or absent: a NIC by match or link)")
			} else {
				dummy = true
			}
		}
		name := get(d, "name")
		if has(d, "link") {
			if has(d, "name") {
				err(p+".name", "not allowed with 'link' (the interface is named by the link)")
			}
			name = get(d, "link")
		}
		switch {
		case !matchStr(reIfname, name):
			err(p+".name", "required: an interface name such as ens21")
		case reserved[pystr(name)]:
			err(p+".name", "'"+pystr(name)+"' is reserved")
		case names[pystr(name)] != "" && !(has(d, "link") && linkOnly[pystr(name)]):
			err(p+".name", fmt.Sprintf("'%s' is already the name of %s", pystr(name), names[pystr(name)]))
		default:
			names[pystr(name)], linkOnly[pystr(name)] = p, false
		}
		switch {
		case dummy:
			if has(d, "match") || has(d, "link") {
				err(p, "a dummy interface has no NIC: neither 'match' nor 'link'")
			}
		case has(d, "match") && has(d, "link"):
			err(p, "exactly one of 'match' or 'link' is allowed")
		case has(d, "link"):
			if !declaredLink(cfg, get(d, "link")) {
				err(p+".link", "'"+pystr(get(d, "link"))+"' is not a declared link (links:)")
			}
		default:
			m, ok := get(d, "match").(dict)
			if !ok || !has(m, "mac") {
				err(p+".match", "required ({mac: ...}), or link")
				break
			}
			for _, k := range m.Keys() {
				if pystr(k) != "mac" {
					err(p+".match."+pystr(k), "unknown key (an interface is matched by its MAC)")
				}
			}
			if res := normMAC(get(m, "mac")); res.err != "" {
				err(p+".match.mac", res.err)
			} else if macs[res.v] != "" {
				err(p+".match.mac", res.v+" is already the MAC of "+macs[res.v]+": a NIC holds one role")
			} else {
				macs[res.v] = p
			}
		}
		addrs, ok := get(d, "addresses").([]any)
		if !ok || len(addrs) == 0 || len(addrs) > maxIfAddresses {
			err(p+".addresses", fmt.Sprintf("required: a list of 1 to %d addresses with a prefix (10.20.0.1/24, 2001:db8::1/64)", maxIfAddresses))
		}
		var own []iface
		for j, a := range addrs {
			ap := fmt.Sprintf("%s.addresses[%d]", p, j)
			res := parseIface4(a)
			if res.err != "" {
				if r6 := parseIface6(a); r6.err == "" {
					res = r6
				}
			}
			if res.err != "" {
				err(ap, "not an address with a prefix (10.20.0.1/24 or 2001:db8::1/64)")
				continue
			}
			if res.v.ip.Is4() && res.v.net.Bits() <= 30 && res.v.isNetOrBroadcast() {
				err(ap, "is the network/broadcast address")
				continue
			}
			bad := false
			for _, o := range own {
				if o.net.Overlaps(res.v.net) {
					err(ap, fmt.Sprintf("%s is in the same network as %s", res.v, o))
					bad = true
				}
			}
			for _, c := range claims {
				if c.net.Overlaps(res.v.net) {
					err(ap, fmt.Sprintf("%s overlaps %s %s", res.v.net, c.label, c.net))
					bad = true
				}
			}
			if !bad {
				own = append(own, res.v)
			}
		}
		for _, o := range own {
			claims = append(claims, claim{p, o.net})
		}
		routes, present := d.Get("routes")
		if !present {
			continue
		}
		rl, ok := routes.([]any)
		if !ok || len(rl) > maxIfRoutes {
			err(p+".routes", fmt.Sprintf("must be a list of at most %d routes {to: NET, via: IP}", maxIfRoutes))
			continue
		}
		for j, r := range rl {
			rp := fmt.Sprintf("%s.routes[%d]", p, j)
			rd, ok := r.(dict)
			if !ok {
				err(rp, "must be a mapping {to: NET, via: IP}")
				continue
			}
			for _, k := range rd.Keys() {
				if pystr(k) != "to" && pystr(k) != "via" {
					err(rp+"."+pystr(k), "unknown key")
				}
			}
			to, terr := parseNetAny(pystr(get(rd, "to")), true)
			if nonstr(get(rd, "to")) || terr != "" {
				err(rp+".to", "required: a network (10.30.0.0/16)")
				continue
			}
			if to.Bits() == 0 {
				err(rp+".to", "a default route belongs to the WAN or an uplink, not to an interface")
				continue
			}
			for _, z := range zones {
				if z.net.Overlaps(to) {
					err(rp+".to", fmt.Sprintf("%s overlaps %s %s", to, z.label, z.net))
				}
			}
			via := parseAddr(get(rd, "via"))
			if via.err != "" {
				err(rp+".via", "required: the next hop's address")
				continue
			}
			if via.v.Is4() != to.Addr().Is4() {
				err(rp+".via", "is of the other address family than 'to'")
				continue
			}
			in := false
			for _, o := range own {
				in = in || (o.net.Contains(via.v) && o.ip != via.v)
			}
			if !in {
				err(rp+".via", via.v.String()+" is not in one of the interface's own networks")
			}
		}
	}
	return errs
}
