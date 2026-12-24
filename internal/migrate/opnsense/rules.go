// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// Filter rule migration (R-FW-59, Q-FW-21 A phase 1): each *Sense filter rule that is in on an interface becomes a dmzd rule in the same position;
// its aliases become aliases (nested ones flattened) and its interface groups groups. A field with no exact meaning (R-MIG-4) writes the rule with
// `enabled: false` and the reason; a floating rule, an out rule and a rule on an interface the migration does not map are listed as not migrated.

// inexactFields are the fields of a rule a phase 1 dmzd rule has no exact meaning for (both layouts).
func inexactFields(r *Node) []string {
	var out []string
	for _, f := range []struct{ path, what string }{
		{"sched", "a schedule (Q-FW-21 phase 3)"}, {"tag", "a packet tag"}, {"tagged", "a packet tag match"}, {"os", "an OS fingerprint"},
		{"icmptype", "ICMP types"}, {"max-src-nodes", "a source limit"}, {"max-src-conn", "a connection limit"}, {"max-src-states", "a state limit"},
		{"max", "a state limit"}, {"dnpipe", "a limiter"}, {"pdnpipe", "a limiter"}, {"defaultqueue", "a traffic shaper queue"},
		{"allowopts", "IP options"}, {"nosync", "no state sync"}, {"tcpflags_any", "TCP flags"}, {"tcpflags1", "TCP flags"}, {"set-prio", "a priority"},
	} {
		if v := strings.TrimSpace(r.Str(f.path)); v != "" && v != "0" || (r.At(f.path) != nil && v == "" && f.path == "allowopts") {
			out = append(out, f.what)
		}
	}
	if st := r.Str("statetype"); st != "" && st != "keep state" && st != "keep" {
		out = append(out, "state type "+st)
	}
	return out
}

var reAliasOK = regexp.MustCompile(`[^a-z0-9_]`)

// ruleMig is the state of one migration of the filter rules.
type ruleMig struct {
	c       *conv
	names   map[string]string // *Sense interface key -> dmzd interface name
	statics map[string]netip.Prefix
	groups  map[string][]string // *Sense group name -> dmzd interface names
	gnames  map[string]string   // *Sense group name -> dmzd group name
	aliases map[string]string   // *Sense alias name -> dmzd alias name
	out     []any               // the aliases written, in first-use order
	used    map[string]bool     // dmzd names taken (aliases, groups, interfaces)
	ids     map[string]bool
	v6      map[string]bool // dmzd interface names with an IPv6 network
}

// migrateRules writes the rules of every filter rule not already expressed (c.consumed); names maps the *Sense interface keys to dmzd names and
// statics their static IPv4 addresses (for `<key>ip`).
func (c *conv) migrateRules(names map[string]string, statics map[string]netip.Prefix, v6 map[string]bool, lanKeys []string) (aliases []any, groups pyyaml.Map, rules []any) {
	m := &ruleMig{c: c, names: names, statics: statics, v6: v6, groups: map[string][]string{}, gnames: map[string]string{}, aliases: map[string]string{},
		used: map[string]bool{"any": true, "self": true, "wan": true, "lan": true, "local": true}, ids: map[string]bool{}}
	for _, n := range names {
		m.used[n] = true
	}
	for _, g := range c.root.At("ifgroups").Children("ifgroupentry") {
		var mem []string
		ok := true
		for _, k := range strings.Fields(g.Str("members")) {
			if n, found := names[k]; found {
				mem = append(mem, n)
			} else {
				ok = false
			}
		}
		if !ok || len(mem) < 2 {
			continue
		}
		name := m.newName(g.Str("ifname"))
		m.groups[g.Str("ifname")], m.gnames[g.Str("ifname")] = mem, name
		ms := make([]any, len(mem))
		for i, x := range mem {
			ms[i] = x
		}
		groups = append(groups, pyyaml.KV{K: name, V: ms})
	}
	var moved, off, skipped []string
	var groupRules []any // report-168: pf evaluates an interface group's rules before the member's own, so they are written first
	type lateID struct {
		r    fwRule
		rule pyyaml.Map
		fate int
		self bool // the rule to self of a zone's "pass any" (Q-MIG-6)
	}
	var late []lateID
	usedGroups := map[string]bool{}
	for _, r := range c.filterRules() {
		if c.consumed[r.n] {
			// report-170: the zone's "pass any" is lan_to_wan: allow for the internet; on *Sense it also let the zone reach the other zones and the
			// networks routed behind them, which the preset does not. That part is written in its place as a rule, to those networks.
			var to []any
			for _, k := range lanKeys {
				if p, ok := statics[k]; ok && k != strings.TrimSpace(r.iface) && p.IsValid() {
					to = append(to, p.Masked().String())
				}
			}
			for _, p := range c.routeNets {
				to = append(to, p.String())
			}
			ifn := names[strings.TrimSpace(r.iface)]
			if ifn == "" {
				c.ruleFates = append(c.ruleFates, RuleFate{Fate: "preset"})
				continue
			}
			fate := len(c.ruleFates)
			if len(to) == 0 {
				c.ruleFates = append(c.ruleFates, RuleFate{Fate: "preset"})
			} else {
				rule := pyyaml.Map{{K: "id", V: ""}, {K: "interface", V: ifn}, {K: "action", V: "pass"}, {K: "to", V: to},
					{K: "comment", V: strings.TrimSpace(r.descr + " (to the other zones; the internet is lan_to_wan: allow)")}}
				// its id is made after every other rule's, so the ids an earlier migration wrote (some count the ids before them) stay as they were
				late = append(late, lateID{r: r, rule: rule, fate: fate})
				c.ruleFates = append(c.ruleFates, RuleFate{Fate: "rule"})
				moved = append(moved, fmt.Sprintf("%s pass any: %s (to the other zones)", r.iface, r.descr))
				rules = append(rules, rule)
			}
			// Q-MIG-6 A: *Sense's any held the firewall itself, and the lan_to_wan preset is the forward chain only: that part is a rule to self
			self := pyyaml.Map{{K: "id", V: ""}, {K: "interface", V: ifn}, {K: "action", V: "pass"}, {K: "to", V: "self"},
				{K: "comment", V: strings.TrimSpace(r.descr + " (to the firewall itself, which *Sense's any held; Q-MIG-6)")}}
			late = append(late, lateID{r: r, rule: self, fate: fate, self: true})
			moved = append(moved, fmt.Sprintf("%s pass any: %s (to the firewall itself)", r.iface, r.descr))
			rules = append(rules, self)
			continue
		}
		label := fmt.Sprintf("%s %s %s: %s", r.iface, r.action, orAny(r.proto), r.descr)
		if r.floating {
			skipped = append(skipped, label+" (a floating rule, Q-FW-21 decision 3)")
			c.ruleFates = append(c.ruleFates, RuleFate{Fate: "not migrated", Why: "a floating rule, Q-FW-21 decision 3"})
			continue
		}
		if r.dir == "out" {
			skipped = append(skipped, label+" (direction out)")
			c.ruleFates = append(c.ruleFates, RuleFate{Fate: "not migrated", Why: "direction out"})
			continue
		}
		ifc, grp, why := m.iface(r.iface)
		if why != "" {
			skipped = append(skipped, label+" ("+why+")")
			c.ruleFates = append(c.ruleFates, RuleFate{Fate: "not migrated", Why: why})
			continue
		}
		rule, reasons, none := m.rule(r)
		if none != "" {
			skipped = append(skipped, label+" ("+none+")")
			c.ruleFates = append(c.ruleFates, RuleFate{Fate: "not migrated", Why: none})
			continue
		}
		rule = append(pyyaml.Map{{K: "id", V: m.id(r)}, {K: "interface", V: ifc}}, rule...)
		if grp != "" {
			usedGroups[grp] = true
		}
		fate := RuleFate{Fate: "rule", ID: fmt.Sprint(rule[0].V)}
		if len(reasons) > 0 {
			rule = append(rule, pyyaml.KV{K: "enabled", V: false})
			off = append(off, label+": "+strings.Join(reasons, ", "))
			fate.Fate, fate.Why = "disabled", strings.Join(reasons, ", ")
		}
		c.ruleFates = append(c.ruleFates, fate)
		moved = append(moved, label)
		if grp != "" {
			groupRules = append(groupRules, rule)
		} else {
			rules = append(rules, rule)
		}
	}
	rules = append(groupRules, rules...)
	for _, x := range late {
		x.rule[0].V = m.id(x.r)
		if x.self {
			c.ruleFates[x.fate].Self = fmt.Sprint(x.rule[0].V)
		} else {
			c.ruleFates[x.fate].ID = fmt.Sprint(x.rule[0].V)
		}
	}
	var keep pyyaml.Map
	for _, g := range groups {
		if usedGroups[fmt.Sprint(g.K)] {
			keep = append(keep, g)
		}
	}
	if len(moved) > 0 {
		c.rep.add(Mapped, "filter rules", "%d rule(s) migrated in their order to `firewall.rules`, after dmzd's fixed rules and before the presets (R-FW-59)", len(moved))
	}
	if len(off) > 0 {
		c.rep.add(Review, "filter rules", "%d rule(s) written with `enabled: false`: a field has no exact meaning in dmzd yet (R-MIG-4). Review each and enable it or remove it:\n%s", len(off), strings.Join(off, "\n"))
	}
	if len(skipped) > 0 {
		c.rep.add(Unmapped, "filter rules", "%d rule(s) not migrated:\n%s", len(skipped), strings.Join(skipped, "\n"))
	}
	return m.out, keep, rules
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// newName is a dmzd name (the alias name rule of R-FW-52) for a *Sense name, unique among the names taken.
func (m *ruleMig) newName(s string) string {
	n := strings.Trim(reAliasOK.ReplaceAllString(strings.ToLower(s), "_"), "_")
	if n == "" || n[0] < 'a' || n[0] > 'z' {
		n = "a_" + n
	}
	if len(n) > 28 {
		n = n[:28]
	}
	base := n
	for i := 2; m.used[n]; i++ {
		n = fmt.Sprintf("%s_%d", base, i)
	}
	m.used[n] = true
	return n
}

// id is a stable rule id: the MVC rule's uuid or the legacy tracker, else a hash of its place and text (R-FW-54).
func (m *ruleMig) id(r fwRule) string {
	var id string
	switch {
	case len(strings.ReplaceAll(r.id, "-", "")) >= 8:
		id = "r-" + strings.ToLower(strings.ReplaceAll(r.id, "-", ""))[:8]
	default:
		h := fnv.New32a()
		fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%d", r.id, r.iface, r.action, r.src, r.dst, r.descr, len(m.ids))
		id = fmt.Sprintf("r-%08x", h.Sum32())
	}
	for base, i := id, 2; m.ids[id]; i++ {
		id = fmt.Sprintf("%s-%d", base, i)
	}
	m.ids[id] = true
	return id
}

// iface is the rule's interface: one dmzd name, a list, or a group; why says why it is not migrated.
func (m *ruleMig) iface(s string) (any, string, string) {
	keys := strings.Split(s, ",")
	if len(keys) == 1 {
		if g, ok := m.gnames[strings.TrimSpace(keys[0])]; ok {
			return g, g, ""
		}
	}
	var out []any
	for _, k := range keys {
		k = strings.TrimSpace(k)
		n, ok := m.names[k]
		if !ok {
			return nil, "", "interface " + k + " is not mapped to a dmzd interface"
		}
		out = append(out, n)
	}
	if len(out) == 1 {
		return out[0], "", ""
	}
	return out, "", ""
}

// rule writes action, proto, from, to and ports; reasons are the fields without an exact meaning (the rule is then written disabled).
func (m *ruleMig) rule(r fwRule) (pyyaml.Map, []string, string) {
	reasons := append([]string{}, r.inexact...)
	if r.gw != "" {
		reasons = append(reasons, "a gateway (policy routing, Q-FW-21 phase 4)")
	}
	if r.notQuick {
		reasons = append(reasons, "not quick (the last match wins)")
	}
	act := r.action
	if act != "pass" && act != "block" && act != "reject" {
		reasons = append(reasons, "action "+act)
		act = "block"
	}
	out := pyyaml.Map{{K: "action", V: act}}
	fam := map[string]string{"inet": "4", "inet6": "6"}[r.ipp]
	proto := orAny(r.proto)
	switch proto {
	case "any", "tcp", "udp", "tcp/udp":
	case "icmp":
		if fam == "6" {
			proto = "ipv6-icmp"
		}
	case "ipv6-icmp", "icmp6":
		proto = "ipv6-icmp"
	default:
		reasons = append(reasons, "protocol "+proto)
		proto = "any"
	}
	if proto == "icmp" {
		fam = "4"
	} else if proto == "ipv6-icmp" {
		fam = "6"
	}
	if proto != "any" {
		out = append(out, pyyaml.KV{K: "proto", V: proto})
	}
	src, sw := m.end(r.src, r.srcNot, false)
	dst, dw := m.end(r.dst, r.dstNot, true)
	if fam == "6" { // an IPv6 rule from or to an interface without an IPv6 network matches nothing here
		for _, e := range []any{src, dst} {
			if n, ok := e.(string); ok && m.isIface(n) && !m.v6[strings.TrimPrefix(n, "!")] && !strings.HasPrefix(n, "!") {
				return nil, nil, "IPv6 only, and " + n + " has no IPv6 network: it matches nothing"
			}
		}
	}
	reasons = append(reasons, sw...)
	reasons = append(reasons, dw...)
	if fam != "" && proto != "icmp" && proto != "ipv6-icmp" { // an inet or inet6 rule: name the family where a side does not already
		all := map[string]string{"4": "0.0.0.0/0", "6": "::/0"}[fam]
		switch {
		case src == nil:
			src = all
		case dst == nil:
			dst = all
		case !m.oneFamily(src, fam) && !m.oneFamily(dst, fam):
			reasons = append(reasons, "IPv"+fam+" only, and neither end is of one family")
		}
	}
	if src != nil {
		out = append(out, pyyaml.KV{K: "from", V: src})
	}
	if dst != nil {
		out = append(out, pyyaml.KV{K: "to", V: dst})
	}
	for _, p := range []struct{ key, val string }{{"ports", r.dstPort}, {"from_ports", r.srcPort}} {
		v := strings.TrimSpace(p.val)
		if v == "" || v == "any" {
			continue
		}
		if proto != "tcp" && proto != "udp" && proto != "tcp/udp" {
			reasons = append(reasons, "ports without tcp or udp")
			continue
		}
		val, why := m.port(v)
		if why != "" {
			reasons = append(reasons, why)
			continue
		}
		out = append(out, pyyaml.KV{K: p.key, V: val})
	}
	if r.log {
		out = append(out, pyyaml.KV{K: "log", V: true})
	}
	if d := cleanComment(r.descr); d != "" {
		out = append(out, pyyaml.KV{K: "comment", V: d})
	}
	return out, reasons, ""
}

// isIface says whether n (perhaps negated) is a dmzd interface name of the migration.
func (m *ruleMig) isIface(n string) bool {
	n = strings.TrimPrefix(n, "!")
	for _, v := range m.names {
		if v == n {
			return true
		}
	}
	return false
}

// cleanComment keeps a description printable and short (R-SEC-56: no line break or control character).
func cleanComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = strings.TrimSpace(s[:120])
	}
	return s
}

// end maps a source or destination: nil for any, a string (with "!" when negated); reasons for what has no exact meaning.
func (m *ruleMig) end(s string, not, dst bool) (any, []string) {
	s = strings.TrimSpace(s)
	neg := func(v string) any {
		if not {
			return "!" + v
		}
		return v
	}
	switch {
	case s == "" || s == "any":
		if not {
			return nil, []string{"'not any'"}
		}
		return nil, nil
	case s == "(self)" || s == "self":
		if !dst || not {
			return nil, []string{"'This Firewall' as a source or negated"}
		}
		return "self", nil
	}
	if n, ok := m.names[s]; ok { // the interface's network
		return neg(n), nil
	}
	if k, found := strings.CutSuffix(s, "ip"); found {
		if p, ok := m.statics[k]; ok {
			return neg(p.Addr().String()), nil
		}
		if _, ok := m.names[k]; ok {
			return "self", []string{"the address of interface " + k + " is not static (written as self, which is every address of the box)"}
		}
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return neg(a.String()), nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return neg(p.Masked().String()), nil
	}
	if a := m.c.aliases[s]; a != nil {
		name, why := m.alias(s)
		if why != "" {
			return nil, []string{why}
		}
		return neg(name), nil
	}
	return nil, []string{"the end " + s + " has no dmzd meaning"}
}

// oneFamily says whether an end already holds addresses of the family fam only (so an inet rule needs no family of its own).
func (m *ruleMig) oneFamily(v any, fam string) bool {
	s := strings.TrimPrefix(fmt.Sprint(v), "!")
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is4() == (fam == "4")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Is4() == (fam == "4")
	}
	if m.isIface(s) { // a zone without IPv6, the WAN and the other interfaces: IPv4 networks only
		return fam == "4" && !m.v6[s]
	}
	for _, e := range m.out { // an alias written by this migration: every item of the family
		al := e.(pyyaml.Map)
		if fmt.Sprint(al[0].V) != s {
			continue
		}
		for _, kv := range al {
			if kv.K != "items" {
				continue
			}
			for _, it := range kv.V.([]any) {
				if p, ok := rulePfx(fmt.Sprint(it)); !ok || p.Addr().Is4() != (fam == "4") {
					return false
				}
			}
			return true
		}
	}
	return false
}

func rulePfx(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil
}

// alias writes a host or network alias (nested ones flattened) and returns its dmzd name.
func (m *ruleMig) alias(s string) (string, string) {
	if n, ok := m.aliases[s]; ok {
		return n, ""
	}
	a := m.c.aliases[s]
	typ := a.Str("type")
	if typ != "host" && typ != "network" {
		return "", "alias " + s + " of type " + typ + " (Q-FW-21 phase 3 brings URL and GeoIP aliases)"
	}
	var items []any
	network := false
	var walk func(string, int) bool
	walk = func(e string, depth int) bool {
		if p, err := netip.ParsePrefix(e); err == nil {
			items = append(items, p.Masked().String())
			network = network || p.Bits() < p.Addr().BitLen()
			return true
		}
		if ad, err := netip.ParseAddr(e); err == nil {
			items = append(items, ad.String())
			return true
		}
		n := m.c.aliases[e]
		if n == nil || depth > 4 || (n.Str("type") != "host" && n.Str("type") != "network") {
			return false
		}
		for _, x := range strings.Fields(aliasContent(n)) {
			if !walk(x, depth+1) {
				return false
			}
		}
		return true
	}
	for _, e := range strings.Fields(aliasContent(a)) {
		if !walk(e, 1) {
			return "", "alias " + s + " holds " + e + ", which is no address or network (a host name, a URL or another kind of alias)"
		}
	}
	if len(items) == 0 {
		return "", "alias " + s + " is empty"
	}
	name := m.newName(s)
	t := "host"
	if network {
		t = "network"
	}
	entry := pyyaml.Map{{K: "name", V: name}, {K: "type", V: t}, {K: "items", V: items}}
	if d := cleanComment(a.Str("description")); d != "" {
		entry = append(entry, pyyaml.KV{K: "comment", V: d})
	}
	m.out = append(m.out, entry)
	m.aliases[s] = name
	return name, ""
}

// port maps a port, a range (a:b or a-b) or a port alias (flattened into a dmzd port alias).
func (m *ruleMig) port(s string) (any, string) {
	if p, ok := parsePort(strings.Replace(s, "-", ":", 1)); ok {
		return p.value(), ""
	}
	if n, ok := m.aliases[s]; ok {
		return n, ""
	}
	ps, ok := m.c.ports(s, 0)
	if !ok {
		return nil, "the port " + s + " has no dmzd meaning"
	}
	items := make([]any, len(ps))
	for i, p := range ps {
		items[i] = p.value()
	}
	name := m.newName(s)
	m.out = append(m.out, pyyaml.Map{{K: "name", V: name}, {K: "type", V: "port"}, {K: "items", V: items}})
	m.aliases[s] = name
	return name, ""
}

// ifaceNames maps the *Sense interface keys of the WAN and the zones to the dmzd interface names (the link, or the name, of each section).
func ifaceNames(wanIf *iface, wan pyyaml.Map, lanIfs []*iface, lans []pyyaml.Map) (map[string]string, map[string]netip.Prefix, map[string]bool) {
	names, statics, v6 := map[string]string{}, map[string]netip.Prefix{}, map[string]bool{}
	nameOf := func(m pyyaml.Map, def string) string {
		for _, kv := range m {
			if kv.K == "link" || kv.K == "name" {
				return fmt.Sprint(kv.V)
			}
		}
		return def
	}
	if wanIf != nil {
		names[wanIf.key] = nameOf(wan, "wan0")
		if !wanIf.dhcp && wanIf.addr.IsValid() {
			statics[wanIf.key] = wanIf.addr
		}
	}
	for i, l := range lanIfs {
		names[l.key] = nameOf(lans[i], zoneName(l))
		statics[l.key] = l.addr
		v6[names[l.key]] = ipv6Prefix(l).IsValid()
	}
	return names, statics, v6
}
