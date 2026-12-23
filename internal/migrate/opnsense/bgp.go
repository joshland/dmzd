// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// BGP of the os-frr plugin (OPNsense/quagga/bgp) to routing.bgp (R-RTG-9, Q-RTG-1 M1). Only what a test with a fixture covers is mapped; every
// other item is a warning in the report that says what it was and what to do by hand. No password, key or `*_file` reference is ever copied: a
// neighbor that had a password is reported as "session authentication not migrated".

type frrPrefix struct {
	name, version, action, network string
	seq                            int
}

type frrClause struct {
	name, action, set string
	id                int
	prefixes          []string // uuids of prefix list entries (match2)
	otherMatch        bool     // match or match3 is set: communities, AS paths: not migrated
}

// frrIdent is a filter or neighbor name of dmzd from a free text: letters, digits, '_' and '-'.
func frrIdent(s, fallback string) string {
	s = strings.Trim(regexp.MustCompile(`-+`).ReplaceAllString(regexp.MustCompile(`[^A-Za-z0-9_-]+`).ReplaceAllString(strings.TrimSpace(s), "-"), "-"), "-")
	if s == "" {
		return fallback
	}
	return s
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

// frrRange reads an FRR prefix-list network: "any", "P", "P le N", "P ge N" or "P ge N le M". ok is false for anything else.
func frrRange(s string) (match string, ge, le *int64, ok bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return "", nil, nil, false
	}
	if f[0] == "any" && len(f) == 1 {
		return "", nil, nil, true
	}
	if _, err := netip.ParsePrefix(f[0]); err != nil {
		return "", nil, nil, false
	}
	match = f[0]
	for i := 1; i+1 < len(f); i += 2 {
		n, err := strconv.ParseInt(f[i+1], 10, 64)
		if err != nil {
			return "", nil, nil, false
		}
		switch f[i] {
		case "ge":
			ge = &n
		case "le":
			le = &n
		default:
			return "", nil, nil, false
		}
	}
	if (len(f)-1)%2 != 0 {
		return "", nil, nil, false
	}
	return match, ge, le, true
}

var frrSetRE = regexp.MustCompile(`^(local-preference|metric|ip next-hop)\s+(\S+)$`)

// bgp converts OPNsense/quagga to the `routing` section (nil when there is nothing to write).
func (c *conv) bgp() pyyaml.Map {
	q := c.root.At("OPNsense/quagga")
	if q == nil {
		return nil
	}
	for _, sec := range []string{"ospf", "ospf6", "rip", "bfd", "static"} {
		if q.On(sec + "/enabled") {
			c.rep.add(Unmapped, "bgp quagga "+sec, "FRR %s is enabled: not migrated (OSPF has a dmzd feature, routing.ospf; the others have none)", sec)
		}
	}
	b := q.Child("bgp")
	if b == nil || len(b.At("neighbors").Children("neighbor")) == 0 {
		return nil
	}
	if !q.On("general/enabled") || !b.On("enabled") {
		c.rep.add(Unmapped, "bgp", "BGP is configured but not enabled in the export: not migrated")
		return nil
	}
	asn := atoi(b.Str("asnumber"))
	if asn < 1 {
		c.rep.add(Unmapped, "bgp", "the BGP AS number is missing: not migrated")
		return nil
	}
	if b.On("graceful") {
		c.rep.add(Unmapped, "bgp graceful", "graceful restart is on: not migrated (dmzd has no graceful restart)")
	}
	for _, sec := range []string{"networks/network", "communitylists/communitylist", "aspaths/aspath"} {
		parts := strings.Split(sec, "/")
		if n := len(b.At(parts[0]).Children(parts[1])); n > 0 {
			c.rep.add(Unmapped, "bgp "+parts[0], "%d %s entries: not migrated", n, parts[0])
		}
	}

	// prefix list entries by uuid, and by name in sequence order
	entries := map[string]*frrPrefix{}
	byName := map[string][]*frrPrefix{}
	for _, p := range b.At("prefixlists").Children("prefixlist") {
		if !p.On("enabled") {
			continue
		}
		e := &frrPrefix{name: p.Str("name"), version: p.Str("version"), action: p.Str("action"), network: p.Str("network"), seq: atoi(p.Str("seqnumber"))}
		entries[p.Attr["uuid"]] = e
		byName[e.name] = append(byName[e.name], e)
	}
	for _, l := range byName {
		sort.SliceStable(l, func(i, j int) bool { return l[i].seq < l[j].seq })
	}
	// enabled route maps by uuid; clauses by name in id order
	maps := map[string]string{} // route map uuid -> name
	clauses := map[string][]frrClause{}
	for _, r := range b.At("routemaps").Children("routemap") {
		if !r.On("enabled") {
			c.rep.add(Off, "bgp routemap", "route map `%s` is disabled in the export: not migrated", r.Str("name"))
			continue
		}
		name := r.Str("name")
		maps[r.Attr["uuid"]] = name
		cl := frrClause{name: name, action: r.Str("action"), id: atoi(r.Str("id")), set: strings.TrimSpace(r.Str("set")),
			otherMatch: strings.TrimSpace(r.Str("match")) != "" || strings.TrimSpace(r.Str("match3")) != ""}
		for _, u := range strings.Split(r.Str("match2"), ",") {
			if u = strings.TrimSpace(u); u != "" {
				cl.prefixes = append(cl.prefixes, u)
			}
		}
		clauses[name] = append(clauses[name], cl)
	}
	for _, l := range clauses {
		sort.SliceStable(l, func(i, j int) bool { return l[i].id < l[j].id })
	}

	// filters, built on demand from the route maps the neighbors use
	var filters []any
	built := map[string]string{}
	filterOf := func(rmName string) string {
		if f, ok := built[rmName]; ok {
			return f
		}
		fname := "rm-" + strings.ToLower(frrIdent(rmName, "map"))
		var rules []any
		for _, cl := range clauses[rmName] {
			where := fmt.Sprintf("route map `%s` clause %d", rmName, cl.id)
			if cl.otherMatch {
				c.rep.add(Unmapped, "bgp routemap", "%s matches on communities or AS paths: the clause was left out (only prefix lists are migrated)", where)
				continue
			}
			set := pyyaml.Map{}
			for _, tok := range regexp.MustCompile(`\s*;\s*|\s*,\s*`).Split(cl.set, -1) {
				if tok == "" {
					continue
				}
				m := frrSetRE.FindStringSubmatch(tok)
				switch {
				case m == nil:
					c.rep.add(Unmapped, "bgp routemap", "%s sets `%s`: not migrated, the clause was written without it", where, tok)
				case m[1] == "local-preference":
					set = append(set, pyyaml.KV{K: "local_pref", V: int64(atoi(m[2]))})
				case m[1] == "metric":
					set = append(set, pyyaml.KV{K: "med", V: int64(atoi(m[2]))})
				default:
					set = append(set, pyyaml.KV{K: "next_hop", V: m[2]})
					c.rep.add(Review, "bgp routemap", "%s sets the next hop to %s: written as a fixed address; if it is the VRRP address, dmzd announces the VIP by `next_hop: vip` under HA (not available until the pair preference is built)", where, m[2])
				}
			}
			action := "accept"
			if cl.action == "deny" {
				action = "reject"
			}
			rule := func(match string, ge, le *int64, act string) pyyaml.Map {
				m := pyyaml.Map{}
				if match != "" {
					m = append(m, pyyaml.KV{K: "match", V: match})
				}
				if ge != nil {
					m = append(m, pyyaml.KV{K: "ge", V: *ge})
				}
				if le != nil {
					m = append(m, pyyaml.KV{K: "le", V: *le})
				}
				if len(set) > 0 && act == "accept" {
					m = append(m, pyyaml.KV{K: "set", V: set})
				}
				return append(m, pyyaml.KV{K: "action", V: act})
			}
			if len(cl.prefixes) == 0 {
				rules = append(rules, rule("", nil, nil, action))
				continue
			}
			seenList := map[string]bool{}
			for _, u := range cl.prefixes {
				e := entries[u]
				if e == nil {
					c.rep.add(Unmapped, "bgp routemap", "%s names a prefix list entry that is not in the export (%s): the clause was left out", where, u)
					continue
				}
				if seenList[e.name] {
					continue
				}
				seenList[e.name] = true
				for _, pe := range byName[e.name] {
					if pe.version != "IPv4" {
						c.rep.add(Unmapped, "bgp prefixlist", "prefix list `%s` has an IPv6 entry: not migrated (routing.bgp neighbors are IPv4)", pe.name)
						continue
					}
					match, ge, le, ok := frrRange(pe.network)
					if !ok {
						c.rep.add(Unmapped, "bgp prefixlist", "prefix list `%s` entry `%s` is not understood: left out", pe.name, pe.network)
						continue
					}
					act := action
					if pe.action == "deny" {
						act = "reject"
						c.rep.add(Review, "bgp prefixlist", "prefix list `%s` has a deny entry (`%s`): written as a reject rule, which differs from FRR only when a later clause of the route map would permit that route", pe.name, pe.network)
					}
					rules = append(rules, rule(match, ge, le, act))
				}
			}
		}
		filters = append(filters, pyyaml.M("name", fname, "default", "reject", "rules", rules))
		built[rmName] = fname
		c.rep.add(Mapped, "bgp routemap", "route map `%s` as filter `%s` (%d rules)", rmName, fname, len(rules))
		return fname
	}

	// peer groups: their settings are the defaults of their members
	type group struct {
		nextHopSelf, defaultOriginate bool
		in, out                       string // route map uuids
	}
	groups := map[string]group{}
	for _, g := range b.At("peergroups").Children("peergroup") {
		if g.On("enabled") {
			groups[g.Attr["uuid"]] = group{g.On("nexthopself"), g.On("defaultoriginate"), g.Str("linkedRoutemapIn"), g.Str("linkedRoutemapOut")}
		}
	}
	// redistribution into BGP: connected and static are mapped, the rest is a warning
	var redist []any
	kernel, kernelMap := false, false // report-60: FRR's kernel redistribution carries the box's default route
	for _, r := range b.At("redistributions").Children("redistribution") {
		if !r.On("enabled") {
			continue
		}
		switch k := r.Str("redistribute"); k {
		case "connected", "static":
			redist = append(redist, k)
		case "kernel":
			kernel = true
			kernelMap = kernelMap || strings.TrimSpace(r.Str("linkedRoutemap")) != ""
			c.rep.add(Unmapped, "bgp redistribution", "redistribution of `kernel` into BGP: its other routes are not migrated (only connected and static are); "+
				"the default route it carried is written per neighbor as `default_originate`")
		default:
			c.rep.add(Unmapped, "bgp redistribution", "redistribution of `%s` into BGP: not migrated (only connected and static are)", k)
		}
		if strings.TrimSpace(r.Str("linkedRoutemap")) != "" {
			c.rep.add(Unmapped, "bgp redistribution", "the route map on the redistribution of `%s` is not migrated", r.Str("redistribute"))
		}
	}

	var neighbors []any
	used := map[string]bool{}
	for i, n := range b.At("neighbors").Children("neighbor") {
		desc := frrIdent(n.Str("description"), fmt.Sprintf("neighbor%d", i+1))
		if !n.On("enabled") {
			c.rep.add(Off, "bgp neighbor", "neighbor `%s` (%s) is disabled in the export: not migrated", desc, n.Str("address"))
			continue
		}
		for used[desc] {
			desc += "-" + strconv.Itoa(i+1)
		}
		used[desc] = true
		addr, err := netip.ParseAddr(strings.TrimSpace(n.Str("address")))
		ras := atoi(n.Str("remoteas"))
		if err != nil || !addr.Is4() || ras < 1 {
			c.rep.add(Unmapped, "bgp neighbor", "neighbor `%s`: only IPv4 neighbors with a remote AS number are migrated (address `%s`, AS `%s`)", desc, n.Str("address"), n.Str("remoteas"))
			continue
		}
		g := groups[n.Str("peergroup")]
		nm := pyyaml.M("name", desc, "address", addr.String(), "asn", int64(ras))
		if us := strings.TrimSpace(n.Str("updatesource")); us != "" {
			if z := c.zoneOfKey(us); z != "" {
				nm = append(nm, pyyaml.KV{K: "source", V: z})
			} else if lb := c.loopbackOfKey(us); lb != "" && atoi(n.Str("multihop")) > 0 { // Q-NET-12: the loopback, now a dummy interface
				nm = append(nm, pyyaml.KV{K: "source", V: lb})
			} else if lb != "" {
				// report-177: a neighbour reached directly (no multihop) from a loopback needs a route to that loopback on the peer, which it can only
				// learn through this session; the field export had this and the sessions stayed in Connect. The zone's own address is the source.
				c.rep.add(Review, "bgp neighbor", "neighbor `%s`: update source `%s` (the loopback `%s`) is not migrated: the neighbor is reached directly "+
					"(no multihop), and from a loopback it could only answer with a route to that address, which it would learn through this session. "+
					"BIRD uses the address of the zone that reaches it. Set `source: %s` only if the peer has a static route to the loopback", desc, us, lb, lb)
			} else {
				c.rep.add(Unmapped, "bgp neighbor", "neighbor `%s`: update source `%s` is not a LAN zone: not migrated (BIRD picks the source address)", desc, us)
			}
		}
		if n.On("nexthopself") || g.nextHopSelf {
			nm = append(nm, pyyaml.KV{K: "next_hop_self", V: true})
		}
		outMap := strings.TrimSpace(n.Str("linkedRoutemapOut")) != "" || strings.TrimSpace(g.out) != ""
		switch {
		case n.On("defaultoriginate") || g.defaultOriginate:
			nm = append(nm, pyyaml.KV{K: "default_originate", V: true})
		case kernel && !outMap && !kernelMap:
			// R-RTG-9, report-60: FRR announced the kernel default (the WAN gateway) to this neighbor; without it the peers lose their default at the cutover.
			// BIRD's default_originate announces it whether or not this node has a default route (R-RTG-7); FRR only while the kernel had one.
			nm = append(nm, pyyaml.KV{K: "default_originate", V: true})
			c.rep.add(Review, "bgp neighbor", "neighbor `%s`: the box announced its default route through the redistribution of `kernel`: written as `default_originate: true` "+
				"(dmzd announces it always, FRR only while the box had a default route)", desc)
		case kernel:
			c.rep.add(Review, "bgp neighbor", "neighbor `%s`: the redistribution of `kernel` may announce the default route through route map filtering: "+
				"set `default_originate: true` if the peer took its default route from this box", desc)
		}
		// report-179: FRR believed the neighbor for whatever its import accepted; dmzd believes it only inside its zone's remote_networks (Q-RTG-7),
		// which the migrator fills from outbound NAT sources alone. The field pair learned nothing until the zone held an envelope.
		c.rep.add(Review, "bgp neighbor", "neighbor `%s`: dmzd believes a neighbor only for prefixes inside its zone's `remote_networks` (R-RTG-15, R-RTG-16); "+
			"the migrator writes there only the networks outbound NAT names. List what the peer announces, or an envelope that holds it, with `learn: bgp` "+
			"(for example `allow: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]`), else its routes are filtered", desc)
		pick := func(own, grp string) string {
			if strings.TrimSpace(own) != "" {
				return strings.TrimSpace(own)
			}
			return strings.TrimSpace(grp)
		}
		if u := pick(n.Str("linkedRoutemapIn"), g.in); u != "" {
			if name, ok := maps[u]; ok {
				nm = append(nm, pyyaml.KV{K: "import", V: filterOf(name)})
			} else {
				c.rep.add(Unmapped, "bgp neighbor", "neighbor `%s`: its inbound route map is disabled or missing: everything is imported", desc)
			}
		}
		exported := false
		if u := pick(n.Str("linkedRoutemapOut"), g.out); u != "" {
			if name, ok := maps[u]; ok {
				nm = append(nm, pyyaml.KV{K: "export", V: filterOf(name)})
				exported = true
			} else {
				c.rep.add(Unmapped, "bgp neighbor", "neighbor `%s`: its outbound route map is disabled or missing", desc)
			}
		}
		if !exported && len(redist) > 0 {
			nm = append(nm, pyyaml.KV{K: "redistribute", V: redist})
			exported = true
		}
		if !exported {
			c.rep.add(Review, "bgp neighbor", "neighbor `%s` has no outbound route map and no redistribution: dmzd exports nothing to it (default deny); add `export` or `redistribute` if it should receive routes", desc)
		}
		c.warnNeighbor(n, desc)
		neighbors = append(neighbors, nm)
		c.rep.add(Mapped, "bgp neighbor", "neighbor `%s` (%s, AS %d)", desc, addr, ras)
	}
	var unused []string
	for name := range clauses {
		if _, ok := built[name]; !ok {
			unused = append(unused, name)
		}
	}
	sort.Strings(unused)
	for _, name := range unused {
		c.rep.add(Unmapped, "bgp routemap", "route map `%s` is not used by an enabled neighbor: not migrated", name)
	}
	if len(neighbors) == 0 {
		return nil
	}
	if c.haOn {
		c.rep.add(Review, "bgp", "this export is an HA pair: in dmzd both nodes speak BGP, the standby is made less preferred by an AS-path prepend (`standby_prepend`, default 2) and the next hop is the VIP (R-RTG-8, built but not yet proved on a rig); set `next_hop: vip` where the export set the VRRP address")
	}
	bgp := pyyaml.M("enabled", true, "asn", int64(asn), "neighbors", neighbors)
	rt := pyyaml.M("bgp", bgp)
	if len(filters) > 0 {
		rt = append(rt, pyyaml.KV{K: "filters", V: filters})
	}
	c.rep.add(Mapped, "bgp", "local AS %d, %d neighbor(s)", asn, len(neighbors))
	return rt
}

// warnNeighbor reports every setting of a neighbor that is not migrated. A password is named, never copied (R-MIG-2).
func (c *conv) warnNeighbor(n *Node, desc string) {
	warn := func(what, why string) { c.rep.add(Unmapped, "bgp neighbor", "neighbor `%s`: %s: %s", desc, what, why) }
	if strings.TrimSpace(n.Str("password")) != "" {
		warn("session authentication", "not migrated, set it up by hand (dmzd has no BGP authentication yet); the password is not copied")
	}
	for _, f := range []struct{ key, what string }{
		{"rrclient", "route reflector client"}, {"asoverride", "AS override"}, {"removeprivateas", "remove private AS"},
		{"bfd", "BFD"}, {"bfd_strict", "BFD strict mode"}, {"disable_connected_check", "disable connected check"}, {"nexthopselfall", "next-hop-self all"},
	} {
		if n.On(f.key) {
			warn(f.what, "not migrated (dmzd has no equivalent)")
		}
	}
	for _, f := range []struct{ key, what string }{
		{"localas", "local AS override"}, {"localip", "local IP"}, {"weight", "weight"}, {"allowas_in", "allowas-in"}, {"attributeunchanged", "attribute-unchanged"},
		{"keepalive", "keepalive timer"}, {"holddown", "hold timer"}, {"connecttimer", "connect timer"}, {"capabilities", "capabilities"},
		{"linklocalinterface", "link-local interface"}, {"linkedPrefixlistIn", "inbound prefix list"}, {"linkedPrefixlistOut", "outbound prefix list"},
	} {
		if v := strings.TrimSpace(n.Str(f.key)); v != "" && v != "0" {
			warn(f.what, "not migrated")
		}
	}
	if v := strings.TrimSpace(n.Str("multihop")); v != "" && v != "0" {
		warn("multihop", "not migrated (set `multihop` on the neighbor by hand with the hop count you need)")
	}
}

// zoneOfKey is the dmzd zone name of an OPNsense interface key (lan, opt1), "" when it is not a LAN zone written to gateway.yml.
func (c *conv) zoneOfKey(key string) string {
	i := c.byKey[key]
	if i == nil {
		return ""
	}
	for _, z := range c.zones {
		if z.name == zoneName(i) {
			return z.name
		}
	}
	return ""
}

// loopbackOfKey is the dummy interface name of the export's loopback interface key (opt1), or "" (Q-NET-12).
func (c *conv) loopbackOfKey(key string) string {
	for _, i := range c.loopbacks {
		if i.key == key {
			return i.dev
		}
	}
	return ""
}
