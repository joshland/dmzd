// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"

	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
)

// uplinkKeys is the closed key set of an `uplinks` entry (R-MWAN-1).
var uplinkKeys = []string{"name", "match", "link", "address", "gateway", "tier", "check", "dhcp_servers"}

// UplinksBuilt lets a document with `uplinks` through. It stays false until the renderer and the selector are built (multiwan.md sections 2 and 3), so a
// field unit that follows testing never accepts a key that would be ignored; the tests turn it on.
var UplinksBuilt = false

// checkUplinks validates `uplinks` and the WAN's `tier` and `check` (R-MWAN-1, R-MWAN-2; Q-RT-3). It stands beside the single- and multi-LAN checks
// and reads the rest of the document itself, as checkRoutes does.
func checkUplinks(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	w, _ := get(cfg, "wan").(dict)
	uv, present := cfg.Get("uplinks")
	if !present {
		for _, k := range []string{"tier", "check"} {
			if w != nil && has(w, k) {
				err("wan."+k, "only in a document with uplinks (R-MWAN-1)")
			}
		}
		return errs
	}
	if !UplinksBuilt {
		err("uplinks", "multi-WAN is not built yet (docs/spec/multiwan.md, Q-RT-3)")
	}
	if !isV2(cfg) {
		err("uplinks", "needs schema_version: 2 (Q-RT-3)")
	}
	list, isList := uv.([]any)
	if !isList || len(list) == 0 {
		return append(errs, "uplinks: must be a non-empty list of WANs beside wan (R-MWAN-1)")
	}
	if len(list)+1 > mwan.MaxMembers {
		err("uplinks", fmt.Sprintf("at most %d uplinks beside wan (R-MWAN-1)", mwan.MaxMembers-1))
	}
	if h, ok := get(cfg, "ha").(dict); ok && truthy(get(h, "enabled")) {
		err("uplinks", "not with ha: multi-WAN is single-node in this stage (Q-RT-3)")
	}
	if w != nil && isStr(get(w, "mode"), "bird") {
		err("uplinks", "not with wan.mode bird (Q-RT-3)")
	}
	if p, ok := get(cfg, "performance").(dict); ok && get(p, "flowtable") == true {
		err("uplinks", "not with performance.flowtable: offloaded flows skip the uplink marks (R-MWAN-1)")
	}
	if w != nil {
		tier(w, "wan", err)
		if _, cerrs := mwan.DecodeCheck("wan.check", get(w, "check")); len(cerrs) > 0 {
			errs = append(errs, cerrs...)
		}
	}

	names, macs, claims, linkOnly := otherInterfaces(cfg)
	for i, e := range list {
		p := fmt.Sprintf("uplinks[%d]", i)
		d, ok := e.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if !inKeys(uplinkKeys, k) {
				err(p+"."+pystr(k), "unknown key")
			}
		}
		name := get(d, "name")
		if has(d, "link") { // named by the link, as wan is (R-CFG-29)
			if has(d, "name") {
				err(p+".name", "not allowed with 'link' (the interface is named by the link)")
			}
			name = get(d, "link")
		}
		switch {
		case !matchStr(reIfname, name):
			err(p+".name", "required: an interface name such as wan1")
		case names[pystr(name)] != "" && !(has(d, "link") && linkOnly[pystr(name)]):
			err(p+".name", fmt.Sprintf("'%s' is already the name of %s", pystr(name), names[pystr(name)]))
		default:
			names[pystr(name)], linkOnly[pystr(name)] = p, false
		}
		switch {
		case has(d, "match") && has(d, "link"):
			err(p, "exactly one of 'match' or 'link' is allowed")
		case has(d, "link"):
			if !declaredLink(cfg, get(d, "link")) {
				err(p+".link", "'"+pystr(get(d, "link"))+"' is not a declared link (links:)")
			}
		default:
			m, ok := get(d, "match").(dict)
			if !ok || m.Len() == 0 {
				err(p+".match", "required ({mac: ...} or {name: ...}), or link")
				break
			}
			for _, k := range m.Keys() {
				if !inKeys(matchKeys, k) {
					err(p+".match."+pystr(k), "unknown key")
				}
			}
			if has(m, "mac") {
				if res := normMAC(get(m, "mac")); res.err != "" {
					err(p+".match.mac", res.err)
				} else if macs[res.v] != "" {
					err(p+".match.mac", res.v+" is already the MAC of "+macs[res.v])
				} else {
					macs[res.v] = p
				}
			}
			if n := get(m, "name"); has(m, "name") && (nonstr(n) || !matchStr(reMatchName, n)) {
				err(p+".match.name", badMatchName)
			}
		}
		a := get(d, "address")
		dhcp := isStr(a, "dhcp")
		var addr *iface
		switch {
		case a == nil:
			err(p+".address", "required (CIDR or 'dhcp')")
		case dhcp:
		default:
			if res := parseIface4(a); res.err != "" {
				err(p+".address", res.err)
			} else if res.v.net.Bits() > 30 {
				err(p+".address", "prefix must be /30 or larger")
			} else if res.v.isNetOrBroadcast() {
				err(p+".address", "is the network/broadcast address")
			} else {
				addr = &res.v
			}
		}
		gw := get(d, "gateway")
		switch {
		case dhcp && gw != nil:
			err(p+".gateway", "not allowed with address 'dhcp'")
		case !dhcp && a != nil && gw == nil:
			err(p+".gateway", "required with a static address")
		case gw != nil:
			if res := parseIP4(gw); res.err != "" {
				err(p+".gateway", res.err)
			} else if addr != nil && !addr.net.Contains(res.v) {
				err(p+".gateway", res.v.String()+" is outside "+addr.net.String())
			} else if addr != nil && res.v == addr.ip {
				err(p+".gateway", "same as the uplink's address")
			}
		}
		if addr != nil {
			for _, c := range claims {
				if c.net.Overlaps(addr.net) {
					err(p+".address", fmt.Sprintf("%s overlaps %s %s", addr.net, c.label, c.net))
				}
			}
			claims = append(claims, claim{p, addr.net})
		}
		if s, present := d.Get("dhcp_servers"); present {
			l, ok := s.([]any)
			switch {
			case !dhcp:
				err(p+".dhcp_servers", "only with address 'dhcp'")
			case !ok || len(l) == 0:
				err(p+".dhcp_servers", "must be a non-empty list of addresses")
			default:
				for j, x := range l {
					if res := parseIP4(x); res.err != "" {
						err(fmt.Sprintf("%s.dhcp_servers[%d]", p, j), res.err)
					}
				}
			}
		}
		tier(d, p, err)
		if _, cerrs := mwan.DecodeCheck(p+".check", get(d, "check")); len(cerrs) > 0 {
			errs = append(errs, cerrs...)
		}
	}
	return errs
}

// tier checks a member's `tier` (R-MWAN-1): an integer 1 to 9.
func tier(d dict, path string, err func(string, string)) {
	v, present := d.Get("tier")
	if !present {
		return
	}
	if n, ok := v.(int64); !ok || n < 1 || n > mwan.MaxTier {
		err(path+".tier", fmt.Sprintf("must be an integer from 1 to %d (1 is used first)", mwan.MaxTier))
	}
}

// declaredLink says whether links: declares name.
func declaredLink(cfg dict, name any) bool {
	s, ok := name.(string)
	if !ok {
		return false
	}
	for _, e := range listOf(get(cfg, "links")) {
		if d, ok := e.(dict); ok && pystr(get(d, "name")) == s {
			return true
		}
	}
	return false
}

// otherInterfaces are what an uplink may not repeat (R-MWAN-1): the interface names (with what holds each), the matched MACs and the networks of the
// WAN, every LAN zone, the HA link, the declared links and the routes.
// linkOnly marks a name only a declared link holds, which one uplink may take with `link:`.
func otherInterfaces(cfg dict) (names, macs map[string]string, claims []claim, linkOnly map[string]bool) {
	names, macs, linkOnly = map[string]string{}, map[string]string{}, map[string]bool{}
	addMAC := func(d dict, label string) {
		if m, ok := get(d, "match").(dict); ok && has(m, "mac") {
			if res := normMAC(get(m, "mac")); res.err == "" {
				macs[res.v] = label
			}
		}
	}
	ifName := func(d dict, def string) string {
		if has(d, "link") {
			return pystr(get(d, "link"))
		}
		return pystr(getd(d, "name", def))
	}
	if w, ok := get(cfg, "wan").(dict); ok {
		names[ifName(w, "wan0")] = "wan"
		addMAC(w, "wan")
		for _, n := range routeWANNets(cfg) {
			if n.Addr().Is4() {
				claims = append(claims, claim{"wan", n})
			}
		}
	}
	lans := listOf(get(cfg, "lan"))
	if l, ok := get(cfg, "lan").(dict); ok {
		lans = []any{l}
	}
	for i, e := range lans {
		d, ok := e.(dict)
		if !ok {
			continue
		}
		label := fmt.Sprintf("lan[%d]", i)
		names[ifName(d, "lan0")] = label
		addMAC(d, label)
		for _, n := range zoneOfDict(d).nets {
			if n.Addr().Is4() {
				claims = append(claims, claim{label, n})
			}
		}
	}
	if h, ok := get(cfg, "ha").(dict); ok {
		if hi, ok := get(h, "interface").(dict); ok {
			names[ifName(hi, "ha0")] = "ha.interface"
			addMAC(hi, "ha.interface")
			if res := parseIface4(get(hi, "address")); res.err == "" {
				claims = append(claims, claim{"ha.interface", res.v.net})
			}
		}
	}
	for i, e := range listOf(get(cfg, "links")) {
		if d, ok := e.(dict); ok {
			if n, ok := get(d, "name").(string); ok && names[n] == "" {
				names[n], linkOnly[n] = fmt.Sprintf("links[%d]", i), true
			}
			addMAC(d, fmt.Sprintf("links[%d]", i))
		}
	}
	for _, n := range routeNets(cfg) {
		if n.Addr().Is4() {
			claims = append(claims, claim{"a route to", n})
		}
	}
	return names, macs, claims, linkOnly
}
