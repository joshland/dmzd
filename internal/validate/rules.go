// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The rule model, phase 1 (Q-FW-21 A): firewall.aliases (R-FW-52), firewall.groups (R-FW-53), firewall.rules (R-FW-54).

var (
	reAliasName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	reRuleID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	fwRuleKeys  = []string{"id", "interface", "action", "proto", "from", "to", "ports", "from_ports", "log", "enabled", "comment"}
	ruleLater   = map[string]string{"schedule": "phase 3", "gateway": "phase 4"}
	aliasWords  = map[string]bool{"any": true, "self": true, "wan": true, "lan": true, "local": true}
)

const (
	maxAliasItems  = 4096
	maxGroupIfaces = 32
)

// ruleIface is an interface a rule may name, with its configured networks; dhcp says its network is only learnt from DHCP.
type ruleIface struct {
	nets  []netip.Prefix
	dhcp  bool
	vpn   bool // a VPN namespace (R-FW-61)
	clash bool // a VPN namespace and an interface share the name: a rule may not name it
	dummy bool // a dummy interface (Q-NET-12): nothing arrives on it, so a rule may not name it as its interface; `to:` may name its address
}

// dummyNote is the error for a dummy named as a rule's interface (Q-NET-12).
const dummyNote = "is a dummy loopback: nothing arrives on it. Name the interface the traffic comes in on, with `to:` its address or self"

// setIface puts an interface in the table; a VPN namespace of the same name makes it a clash.
func setIface(out map[string]ruleIface, name string, ri ruleIface) {
	if prev, ok := out[name]; ok && prev.vpn {
		ri.clash = true
	}
	out[name] = ri
}

// ruleIfaces are the interfaces a rule may name (R-FW-54): the WAN, every LAN zone, every uplink and every plain interface; and every VPN
// namespace by its name (R-FW-61), its networks the tunnels' addresses and the networks their peers route.
func ruleIfaces(cfg dict) map[string]ruleIface {
	out := vpnZones(cfg)
	if w, ok := get(cfg, "wan").(dict); ok {
		name := pystr(getd(w, "name", "wan0"))
		if has(w, "link") {
			name = pystr(get(w, "link"))
		}
		setIface(out, name, ruleIface{nets: routeWANNets(cfg), dhcp: pyEqStr(get(w, "address"), "dhcp")})
	}
	lans := listOf(get(cfg, "lan"))
	if l, ok := get(cfg, "lan").(dict); ok {
		lans = []any{l}
	}
	for _, e := range lans {
		if d, ok := e.(dict); ok {
			z := zoneOfDict(d)
			setIface(out, z.name, ruleIface{nets: z.nets})
		}
	}
	for _, e := range listOf(get(cfg, "uplinks")) {
		d, ok := e.(dict)
		if !ok {
			continue
		}
		name := pystr(get(d, "name"))
		if has(d, "link") {
			name = pystr(get(d, "link"))
		}
		ri := ruleIface{dhcp: pyEqStr(get(d, "address"), "dhcp")}
		if res := parseIface4(get(d, "address")); res.err == "" {
			ri.nets = []netip.Prefix{res.v.net}
		}
		setIface(out, name, ri)
	}
	for _, e := range listOf(get(cfg, "interfaces")) {
		d, ok := e.(dict)
		if !ok {
			continue
		}
		name := pystr(get(d, "name"))
		if has(d, "link") {
			name = pystr(get(d, "link"))
		}
		ri := ruleIface{dummy: pyEqStr(get(d, "kind"), "dummy")}
		for _, a := range listOf(get(d, "addresses")) {
			if p, err := netip.ParsePrefix(strings.TrimSpace(pystr(a))); err == nil {
				ri.nets = append(ri.nets, p.Masked())
			}
		}
		setIface(out, name, ri)
	}
	return out
}

// vpnZones are the VPN namespaces (R-VPN-1: a group's shared one, named after the group; an isolated tunnel's, <group>-<tunnel>; an IPsec tunnel's
// namespace, IPsecDefaultNamespace when unset) with their networks (R-FW-61).
func vpnZones(cfg dict) map[string]ruleIface {
	out := map[string]ruleIface{}
	add := func(ns string, nets ...netip.Prefix) {
		z := out[ns]
		z.vpn = true
		for _, n := range nets {
			if n.IsValid() && !slices.Contains(z.nets, n) {
				z.nets = append(z.nets, n)
			}
		}
		out[ns] = z
	}
	if vpn, ok := get(cfg, "vpn").(dict); ok {
		for _, k := range vpn.Keys() {
			group := pystr(k)
			g, _ := vpn.Get(k)
			gd, ok := g.(dict)
			if !ok {
				continue
			}
			for _, tv := range listOf(get(gd, "tunnels")) {
				t, ok := tv.(dict)
				if !ok {
					continue
				}
				ns := group
				if truthy(get(t, "isolate")) {
					ns = group + "-" + pystr(get(t, "name"))
				}
				var nets []netip.Prefix
				if res := parseIface4(get(t, "address")); res.err == "" {
					nets = append(nets, res.v.net)
				}
				for _, pv := range listOf(get(t, "peers")) {
					p, ok := pv.(dict)
					if !ok {
						continue
					}
					if a, err := netip.ParseAddr(strings.TrimSpace(pystr(get(p, "ip")))); err == nil && get(p, "ip") != nil {
						nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
					}
					for _, x := range listOf(get(p, "remote_prefixes")) {
						if n, err := netip.ParsePrefix(strings.TrimSpace(pystr(x))); err == nil {
							nets = append(nets, n.Masked())
						}
					}
				}
				add(ns, nets...)
			}
		}
	}
	if sec, ok := get(cfg, "ipsec").(dict); ok {
		for _, tv := range listOf(get(sec, "tunnels")) {
			t, ok := tv.(dict)
			if !ok {
				continue
			}
			ns := IPsecDefaultNamespace
			if get(t, "namespace") != nil {
				ns = pystr(get(t, "namespace"))
			}
			var nets []netip.Prefix
			for _, x := range listOf(get(t, "peer_networks")) {
				if n, err := netip.ParsePrefix(strings.TrimSpace(pystr(x))); err == nil {
					nets = append(nets, n.Masked())
				}
			}
			add(ns, nets...)
		}
	}
	return out
}

func pyEqStr(v any, s string) bool { x, ok := v.(string); return ok && x == s }

// aliasInfo is what a rule needs to know of an alias: its type and the families it holds.
type aliasInfo struct {
	typ    string
	v4, v6 bool
}

// checkRules validates firewall.aliases, firewall.groups and firewall.rules (R-FW-52, R-FW-53, R-FW-54).
func checkRules(cfg dict) []string {
	fw, ok := get(cfg, "firewall").(dict)
	if !ok {
		return nil
	}
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	_, hasA := fw.Get("aliases")
	_, hasG := fw.Get("groups")
	_, hasR := fw.Get("rules")
	if !hasA && !hasG && !hasR {
		return nil
	}
	if !isV2(cfg) {
		for _, k := range []string{"aliases", "groups", "rules"} {
			if has(fw, k) {
				err("firewall."+k, "needs schema_version: 2 (Q-FW-21)")
			}
		}
		return errs
	}
	ifaces := ruleIfaces(cfg)
	taken := func(path, name string, seen map[string]string) bool {
		switch {
		case !reAliasName.MatchString(name):
			err(path, "must be lowercase letters, digits and _, starting with a letter, at most 31 characters")
		case aliasWords[name]:
			err(path, "'"+name+"' is reserved")
		case seen[name] != "":
			err(path, fmt.Sprintf("'%s' is already the name of %s", name, seen[name]))
		default:
			if _, isIf := ifaces[name]; isIf {
				err(path, fmt.Sprintf("'%s' is an interface name", name))
				return true
			}
			return false
		}
		return true
	}
	seen := map[string]string{}
	aliases := map[string]aliasInfo{}
	if v, present := fw.Get("aliases"); present {
		list, ok := v.([]any)
		if !ok {
			err("firewall.aliases", "must be a list of {name, type, items}")
		}
		for i, e := range list {
			p := fmt.Sprintf("firewall.aliases[%d]", i)
			d, ok := e.(dict)
			if !ok {
				err(p, "must be a mapping {name, type, items}")
				continue
			}
			for _, k := range d.Keys() {
				if !inKeys([]string{"name", "type", "items", "comment"}, k) {
					err(p+"."+pystr(k), "unknown key")
				}
			}
			name, _ := get(d, "name").(string)
			if !taken(p+".name", name, seen) {
				seen[name] = p
			}
			typ, _ := get(d, "type").(string)
			if typ != "host" && typ != "network" && typ != "port" {
				err(p+".type", "must be host, network or port")
				continue
			}
			ai := aliasInfo{typ: typ}
			items, ok := get(d, "items").([]any)
			if !ok || len(items) == 0 || len(items) > maxAliasItems {
				err(p+".items", fmt.Sprintf("must be a list of 1 to %d entries", maxAliasItems))
				continue
			}
			if typ == "port" {
				if e := parsePorts(items); e != "" {
					err(p+".items", e)
				}
			} else {
				for j, x := range items {
					s, isS := x.(string)
					if !isS {
						err(fmt.Sprintf("%s.items[%d]", p, j), "must be an address or a network")
						continue
					}
					if _, isAlias := aliases[s]; isAlias || seen[s] != "" {
						err(fmt.Sprintf("%s.items[%d]", p, j), "an alias names no other alias (list its entries)")
						continue
					}
					a, ok := ruleAddr(s, typ == "network")
					if !ok {
						err(fmt.Sprintf("%s.items[%d]", p, j), fmt.Sprintf("%s is not %s", pyrepr(s), map[bool]string{true: "an address or a network without host bits", false: "an address"}[typ == "network"]))
						continue
					}
					ai.v4 = ai.v4 || a.Addr().Is4()
					ai.v6 = ai.v6 || a.Addr().Is6()
				}
			}
			if name != "" {
				aliases[name] = ai
			}
		}
	}
	groups := map[string]bool{}
	if v, present := fw.Get("groups"); present {
		g, ok := v.(dict)
		if !ok {
			err("firewall.groups", "must be a mapping of a group name to a list of interfaces")
		} else {
			for _, k := range g.Keys() {
				name := pystr(k)
				p := "firewall.groups." + name
				if !taken(p, name, seen) {
					seen[name] = p
				}
				l, ok := get(g, name).([]any)
				if !ok || len(l) < 2 || len(l) > maxGroupIfaces {
					err(p, fmt.Sprintf("must be a list of 2 to %d interface names", maxGroupIfaces))
					continue
				}
				dup := map[string]bool{}
				for j, x := range l {
					s, _ := x.(string)
					if ri, isIf := ifaces[s]; !isIf {
						err(fmt.Sprintf("%s[%d]", p, j), fmt.Sprintf("%s is not an interface a rule may name (%s)", pyrepr(x), ifaceList(ifaces)))
					} else if ri.dummy {
						err(fmt.Sprintf("%s[%d]", p, j), "'"+s+"' "+dummyNote)
					} else if dup[s] {
						err(fmt.Sprintf("%s[%d]", p, j), "'"+s+"' is listed twice")
					}
					dup[s] = true
				}
				groups[name] = true
			}
		}
	}
	v, present := fw.Get("rules")
	if !present {
		return errs
	}
	list, ok := v.([]any)
	if !ok {
		return append(errs, "firewall.rules: must be a list of rules")
	}
	ids := map[string]string{}
	for i, e := range list {
		p := fmt.Sprintf("firewall.rules[%d]", i)
		d, ok := e.(dict)
		if !ok {
			err(p, "must be a mapping")
			continue
		}
		for _, k := range d.Keys() {
			if ph, later := ruleLater[pystr(k)]; later {
				err(p+"."+pystr(k), "comes with Q-FW-21 "+ph+": not built yet")
			} else if !inKeys(fwRuleKeys, k) {
				err(p+"."+pystr(k), "unknown key")
			}
		}
		if id, present := d.Get("id"); present {
			s, _ := id.(string)
			switch {
			case !reRuleID.MatchString(s):
				err(p+".id", "must be letters, digits, _ and -, at most 32 characters (r-1a2b3c4d)")
			case ids[s] != "":
				err(p+".id", fmt.Sprintf("'%s' is already the id of %s", s, ids[s]))
			default:
				ids[s] = p
			}
		}
		ruleInterface(p, get(d, "interface"), ifaces, groups, err)
		if a, _ := get(d, "action").(string); a != "pass" && a != "block" && a != "reject" {
			err(p+".action", "required: pass, block or reject")
		}
		proto, _ := getd(d, "proto", "any").(string)
		v4, v6 := true, true
		switch proto {
		case "any", "tcp", "udp", "tcp/udp":
		case "icmp":
			v6 = false
		case "ipv6-icmp":
			v4 = false
		default:
			err(p+".proto", "must be any, tcp, udp, tcp/udp, icmp or ipv6-icmp")
		}
		for _, k := range []string{"ports", "from_ports"} {
			pv, present := d.Get(k)
			if !present {
				continue
			}
			if proto != "tcp" && proto != "udp" && proto != "tcp/udp" {
				err(p+"."+k, "only with proto tcp, udp or tcp/udp")
				continue
			}
			if s, isS := pv.(string); isS && !rePortPair.MatchString(s) {
				if a, ok := aliases[s]; !ok || a.typ != "port" {
					err(p+"."+k, fmt.Sprintf("%s is not a port, a range or a port alias", pyrepr(s)))
				}
				continue
			}
			if _, isL := pv.([]any); !isL {
				pv = []any{pv}
			}
			if e := parsePorts(pv); e != "" {
				err(p+"."+k, e)
			}
		}
		f4, f6 := ruleSide(p+".from", get(d, "from"), false, ifaces, aliases, err)
		t4, t6 := ruleSide(p+".to", get(d, "to"), true, ifaces, aliases, err)
		if !(v4 && f4 && t4) && !(v6 && f6 && t6) {
			err(p, "from, to and proto have no address family in common")
		}
		for _, k := range []string{"log", "enabled"} {
			if x, present := d.Get(k); present {
				if _, isB := x.(bool); !isB {
					err(p+"."+k, "must be true or false")
				}
			}
		}
		if c, present := d.Get("comment"); present {
			if _, isS := c.(string); !isS {
				err(p+".comment", "must be a string")
			}
		}
	}
	return errs
}

// ruleInterface checks a rule's interface: a name, a list of names, or a group (R-FW-54).
func ruleInterface(p string, v any, ifaces map[string]ruleIface, groups map[string]bool, err func(string, string)) {
	vals, isL := v.([]any)
	if !isL {
		if v == nil {
			err(p+".interface", "required: an interface, a list of them or a group")
			return
		}
		vals = []any{v}
	} else if len(vals) == 0 {
		err(p+".interface", "required: an interface, a list of them or a group")
		return
	}
	for _, x := range vals {
		s, _ := x.(string)
		if ri, ok := ifaces[s]; ok {
			if ri.clash {
				err(p+".interface", "'"+s+"' is both a VPN namespace and an interface: rename one (R-FW-61)")
			}
			if ri.dummy {
				err(p+".interface", "'"+s+"' "+dummyNote)
			}
			continue
		}
		if groups[s] && !isL {
			continue
		}
		if groups[s] {
			err(p+".interface", "a group is named alone, not in a list")
			continue
		}
		err(p+".interface", fmt.Sprintf("%s is not an interface a rule may name or a group (%s)", pyrepr(x), ifaceList(ifaces)))
	}
}

// ruleSide checks a rule's from or to and says which families it admits (R-FW-54).
func ruleSide(p string, v any, to bool, ifaces map[string]ruleIface, aliases map[string]aliasInfo, err func(string, string)) (v4, v6 bool) {
	if v == nil {
		return true, true
	}
	vals, isL := v.([]any)
	if !isL {
		vals = []any{v}
	} else if len(vals) == 0 {
		err(p, "an empty list matches nothing: leave it out for any")
		return true, true
	}
	for _, x := range vals {
		s, isS := x.(string)
		if !isS {
			err(p, fmt.Sprintf("%s is not an address, a network, an alias or an interface", pyrepr(x)))
			continue
		}
		neg := strings.HasPrefix(s, "!")
		if neg {
			if len(vals) > 1 {
				err(p, "'!' is for a single value, not inside a list")
			}
			s = strings.TrimPrefix(s, "!")
		}
		switch {
		case s == "any":
			if neg {
				err(p, "'!any' matches nothing")
			}
			if len(vals) > 1 {
				err(p, "'any' is alone, not in a list")
			}
			return true, true
		case s == "self":
			if !to {
				err(p, "self is only a destination")
			} else if neg {
				err(p, "'!self' is not supported: name the destinations")
			}
			v4, v6 = true, true
		default:
			if a, ok := aliases[s]; ok {
				if a.typ == "port" {
					err(p, "'"+s+"' is a port alias")
				}
				v4, v6 = v4 || a.v4 || neg, v6 || a.v6 || neg
				continue
			}
			if ri, ok := ifaces[s]; ok {
				if ri.dhcp || len(ri.nets) == 0 {
					err(p, "'"+s+"' has no configured network (its address comes from DHCP): name the network")
					continue
				}
				for _, n := range ri.nets {
					v4, v6 = v4 || n.Addr().Is4() || neg, v6 || n.Addr().Is6() || neg
				}
				continue
			}
			a, ok := ruleAddr(s, true)
			if !ok {
				err(p, fmt.Sprintf("%s is not an address, a network without host bits, an alias or an interface", pyrepr(s)))
				continue
			}
			v4, v6 = v4 || a.Addr().Is4() || neg, v6 || a.Addr().Is6() || neg
		}
	}
	return v4, v6
}

// ruleAddr reads an address (as a /32 or /128) or, when nets, a network without host bits.
func ruleAddr(s string, nets bool) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), true
	}
	if !nets {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Masked() != p {
		return netip.Prefix{}, false
	}
	return p, true
}

func ifaceList(ifaces map[string]ruleIface) string {
	names := make([]string, 0, len(ifaces))
	for n := range ifaces {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
