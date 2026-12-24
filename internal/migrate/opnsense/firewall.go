// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

func (c *conv) readAliases() {
	c.aliases = map[string]*Node{}
	all := append(c.root.At("OPNsense/Firewall/Alias/aliases").Children("alias"), c.root.At("aliases").Children("alias")...) // pfSense: root <aliases>
	for _, a := range all {
		if a.On("enabled") || a.Child("enabled") == nil {
			c.aliases[a.Str("name")] = a
		}
	}
}

// aliasContent is an alias's entries, space separated: OPNsense writes them in <content> (one per line), pfSense in <address> (R-MIG-11).
func aliasContent(a *Node) string {
	if s := a.Str("content"); s != "" {
		return s
	}
	return a.Str("address")
}

// hosts resolves a name or address to IPv4 addresses (nested aliases up to four deep). ok is false for anything else (networks, urltables, geoip, interface names).
func (c *conv) hosts(s string, depth int) (out []string, ok bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return []string{a.String()}, a.Is4()
	}
	al := c.aliases[s]
	if al == nil || depth > 4 || al.Str("type") != "host" {
		return nil, false
	}
	for _, e := range strings.Fields(aliasContent(al)) {
		h, ok := c.hosts(e, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, h...)
	}
	return out, len(out) > 0
}

// portSpec is a port or a port range (OPNsense writes a range as low:high; the schema as 'low-high'). hi is 0 for one port.
type portSpec struct{ lo, hi int }

// value is the port as the schema writes it: an integer, or 'low-high' for a range.
func (p portSpec) value() any {
	if p.hi == 0 {
		return p.lo
	}
	return fmt.Sprintf("%d-%d", p.lo, p.hi)
}

// parsePort reads one port or range "a" or "a:b" (a < b; "a:a" is the port a). ok is false for anything else.
func parsePort(s string) (portSpec, bool) {
	if n, err := strconv.Atoi(s); err == nil {
		return portSpec{lo: n}, n >= 1 && n <= 65535
	}
	a, b, found := strings.Cut(s, ":")
	if !found {
		return portSpec{}, false
	}
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return portSpec{}, false
	}
	if lo == hi {
		return portSpec{lo: lo}, true
	}
	return portSpec{lo: lo, hi: hi}, true
}

// ports resolves a port, a port range or a port alias (nested up to four deep) to ports and ranges. An unknown name is not ok.
func (c *conv) ports(s string, depth int) (out []portSpec, ok bool) {
	s = strings.TrimSpace(s)
	if p, ok := parsePort(s); ok {
		return []portSpec{p}, true
	}
	al := c.aliases[s]
	if al == nil || depth > 4 || al.Str("type") != "port" {
		return nil, false
	}
	for _, e := range strings.Fields(aliasContent(al)) {
		p, ok := c.ports(e, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, p...)
	}
	return out, len(out) > 0
}

// cidrs resolves a source to the IPv4 networks it stands for: an address (a /32), a canonical CIDR, or a host or network alias (nested up to four deep,
// each entry of the alias one network). ok is false for anything else (interface names, groups, urltables, IPv6, non-canonical CIDRs).
func (c *conv) cidrs(s string, depth int) (out []netip.Prefix, ok bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is4() {
			return nil, false
		}
		return []netip.Prefix{netip.PrefixFrom(a, 32)}, true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return []netip.Prefix{p}, p.Addr().Is4() && p == p.Masked()
	}
	al := c.aliases[s]
	if al == nil || depth > 4 || (al.Str("type") != "host" && al.Str("type") != "network") {
		return nil, false
	}
	for _, e := range strings.Fields(aliasContent(al)) {
		p, ok := c.cidrs(e, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, p...)
	}
	return out, len(out) > 0
}

// fromText is a source as the schema's `from` writes it: a host as its address, a network as its CIDR.
func fromText(p netip.Prefix) string {
	if p.Bits() == 32 {
		return p.Addr().String()
	}
	return p.String()
}

func (c *conv) firewall(wan *iface, lans []*iface, zones []pyyaml.Map) pyyaml.Map {
	fw := pyyaml.Map{}
	allow := c.lanAllowAll(lans)
	if allow {
		fw = append(fw, pyyaml.KV{K: "lan_to_wan", V: "allow"})
		c.rep.add(Mapped, "firewall", "an enabled LAN rule passes any source to any destination: `lan_to_wan: allow`")
	} else {
		fw = append(fw, pyyaml.KV{K: "lan_to_wan", V: "deny"})
		c.rep.add(Review, "firewall", "no LAN rule that passes everything to any destination was found: `lan_to_wan: deny`. dmzd's v1 matrix cannot express per-destination LAN rules")
	}
	// Q-MIG-6 A: the access to the box is the export's. The WAN's rules are written as rules (R-FW-59) and every rule but one to self is in the
	// input chain too (R-FW-55), so dmzd's default ping on the WAN (report-63) is not added.
	fw = append(fw, pyyaml.KV{K: "wan_to_local", V: []any{}})
	c.rep.add(Review, "firewall", "`wan_to_local: []`: the WAN answers what the export's WAN rules admitted, written as rules, and nothing more; dmzd's default ping is not added (Q-MIG-6). Add `wan_to_local: [icmp]` to answer ping")
	if !c.root.On("system/ssh/enabled") {
		c.rep.add(Review, "firewall", "ssh was not enabled in the export: the first LAN zone still admits it, because the lock-out guard needs one zone that does (Q-FW-1)")
	}
	// Q-MIG-6 A: no zone gets dmzd's default access to the box (ping, ssh, DNS); the first LAN keeps ssh, as *Sense's anti-lockout rule, and a
	// zone with DHCP keeps dhcp, which *Sense opens by itself (lan(), localOf). The rest comes from the export's rules.
	fw = append(fw, pyyaml.KV{K: "lan_to_local", V: []any{}})
	for _, l := range lans[min(1, len(lans)):] {
		if c.dhcp(l) == nil {
			c.rep.add(Review, "zone "+zoneName(l), "the zone reaches the box only as the export's rules allowed (Q-MIG-6): dmzd's default ping, ssh and DNS to the box are not added; give the zone `to_local` to add them")
		}
	}
	if pf := c.portForwards(wan); len(pf) > 0 {
		fw = append(fw, pyyaml.KV{K: "port_forwards", V: pf})
	}
	if sn := c.snat(wan); len(sn) > 0 {
		fw = append(fw, pyyaml.KV{K: "snat", V: sn})
	}
	var lanKeys []string
	for _, l := range lans {
		lanKeys = append(lanKeys, l.key)
	}
	aliases, groups, rules := c.migrateRules(c.ifNames, c.ifStatics, c.ifV6, lanKeys) // R-FW-59: every other filter rule, in its place
	if len(aliases) > 0 {
		fw = append(fw, pyyaml.KV{K: "aliases", V: aliases})
	}
	if len(groups) > 0 {
		fw = append(fw, pyyaml.KV{K: "groups", V: groups})
	}
	if len(rules) > 0 {
		fw = append(fw, pyyaml.KV{K: "rules", V: rules})
	}
	return fw
}

// lanAllowAll finds the default "LAN to any" pass rule (R-MIG-6): enabled, pass, on a LAN interface, any protocol, source any or the LAN net, destination any, no gateway.
func (c *conv) lanAllowAll(lans []*iface) bool {
	for _, r := range c.filterRules() {
		if r.action != "pass" || r.gw != "" || r.srcNot || r.dstNot {
			continue
		}
		if r.proto != "" && r.proto != "any" {
			continue
		}
		if r.dir != "" && r.dir != "in" {
			continue
		}
		if r.ipp != "" && r.ipp != "inet" && r.ipp != "inet46" {
			continue
		}
		if r.src != "any" && r.src != "" && r.src != "lan" {
			continue
		}
		if r.dst != "any" && r.dst != "" {
			continue
		}
		for _, ifc := range strings.Split(r.iface, ",") {
			for _, l := range lans {
				if strings.TrimSpace(ifc) == l.key && c.lastOn(r, l.key) {
					c.consumed[r.n] = true // it is now `lan_to_wan: allow`, not a rule left over
					return true
				}
			}
		}
	}
	return false
}

// lastOn says whether no enabled rule other than a pass follows r on the interface key: only then may "LAN to any" become the lan_to_wan preset, which dmzd decides
// after the migrated rules (R-FW-59; a rule after it would otherwise be decided first). A later rule of the other family, a floating one and an
// out one cannot be decided first and do not count.
func (c *conv) lastOn(r fwRule, key string) bool {
	after := false
	for _, x := range c.filterRules() {
		if x.n == r.n {
			after = true
			continue
		}
		if !after || x.floating || x.dir == "out" || (r.ipp == "inet" && x.ipp == "inet6") || (r.ipp == "inet6" && x.ipp == "inet") {
			continue // never decided before it: not migrated, or of the other family
		}
		if x.action == "" || x.action == "pass" {
			// a pass after "LAN to any" was dead on *Sense (the first match wins) and, decided first by dmzd, passes what the preset passes
			// anyway: it does not change the outcome (field, 2026-12-22: "Default allow LAN to any" then per-group "Allow Egress" rules gave
			// lan_to_wan: deny and no way to the internet, which migrate check reported as DIFFERS)
			continue
		}
		for _, k := range strings.Split(x.iface, ",") {
			if strings.TrimSpace(k) == key {
				return false
			}
		}
	}
	return true
}

// fwRule is one enabled filter rule in the terms both layouts share (R-MIG-11, report-53).
type fwRule struct {
	n                                                   *Node
	iface, action, proto, src, dst, gw, dir, ipp, descr string
	srcNot, dstNot                                      bool
	// what rule migration reads (R-FW-59): the ports, whether the rule is floating or not quick, logging, and the fields without an exact meaning
	srcPort, dstPort, id string
	floating, notQuick   bool
	log                  bool
	inexact              []string
}

// filterRules is every enabled filter rule: the OPNsense MVC list (OPNsense/Firewall/Filter/rules/rule) and the legacy list (filter/rule) that
// pfSense and older OPNsense keep (report-53: the legacy list was not read). A legacy rule is enabled unless `<disabled>` is present and not 0;
// its action is `<type>` (default pass), its ends `<network>`, `<address>` or `<any/>`, negated by `<not/>`.
func (c *conv) filterRules() []fwRule {
	var out []fwRule
	for _, r := range bySequence(c.root.At("OPNsense/Firewall/Filter/rules").Children("rule"), func(n *Node) string { return n.Str("sequence") }) {
		if r.Str("enabled") == "0" || r.Flag("disabled") {
			continue
		}
		out = append(out, fwRule{n: r, iface: r.Str("interface"), action: r.Str("action"), proto: strings.ToLower(r.Str("protocol")), src: r.Str("source_net"),
			dst: r.Str("destination_net"), gw: r.Str("gateway"), dir: r.Str("direction"), ipp: r.Str("ipprotocol"), descr: r.Str("description"),
			srcNot: r.Str("source_not") == "1", dstNot: r.Str("destination_not") == "1",
			srcPort: r.Str("source_port"), dstPort: r.Str("destination_port"), id: r.Attr["uuid"], log: r.Str("log") == "1",
			floating: r.Str("floating") == "1", notQuick: r.Str("quick") == "0", inexact: inexactFields(r)})
	}
	end := func(r *Node, side string) (string, bool) {
		e := r.At(side)
		net := "any"
		switch {
		case e.At("network") != nil:
			net = e.Str("network")
		case e.At("address") != nil:
			net = e.Str("address")
		}
		return net, e.At("not") != nil
	}
	for _, r := range c.root.At("filter").Children("rule") {
		if r.Flag("disabled") {
			continue
		}
		act := r.Str("type")
		if act == "" {
			act = "pass"
		}
		src, sn := end(r, "source")
		dst, dn := end(r, "destination")
		out = append(out, fwRule{n: r, iface: r.Str("interface"), action: act, proto: strings.ToLower(r.Str("protocol")), src: src, dst: dst, gw: r.Str("gateway"),
			dir: r.Str("direction"), ipp: r.Str("ipprotocol"), descr: r.Str("descr"), srcNot: sn, dstNot: dn,
			srcPort: r.Str("source/port"), dstPort: r.Str("destination/port"), id: r.Str("tracker"), log: r.At("log") != nil,
			floating: r.Str("floating") == "yes", notQuick: r.Str("floating") == "yes" && r.At("quick") == nil, inexact: inexactFields(r)})
	}
	return out
}

// localOf is a zone's to_local (Q-MIG-6 A): ssh on the first LAN (the lock-out guard, Q-FW-1, as *Sense's anti-lockout rule) and dhcp on a zone that
// serves it (*Sense opens it by itself); everything else the box answers comes from the export's rules. nil: the zone needs no to_local of its own.
func localOf(first, dhcp bool) []any {
	var l []any
	if first {
		l = append(l, "ssh")
	}
	if dhcp {
		l = append(l, "dhcp")
	}
	return l
}

// portForwards maps destination NAT rules (R-MIG-6): TCP and/or UDP, one IPv4 target that is on a LAN zone or behind a mapped route, a WAN address,
// ports or port aliases (ranges too, when the local port is the same range), and a source that is any, or a CIDR, host or alias (R-NAT-1 `from`).
func (c *conv) portForwards(wan *iface) []any {
	var out []any
	if wan == nil {
		return nil
	}
	skipped := 0
	for _, n := range c.root.At("nat").Children("rule") {
		descr := n.Str("descr")
		if n.Flag("disabled") {
			skipped++
			continue
		}
		why := ""
		var wanIP string
		var protos []string
		var dports, lports []portSpec
		var from []netip.Prefix
		var to string
		switch {
		case n.Str("nordr") == "1":
			why = "a no-redirect rule"
		case n.Str("interface") != wan.key:
			why = "not on the WAN interface (NAT reflection or another interface)"
		case n.Str("ipprotocol") != "" && n.Str("ipprotocol") != "inet":
			why = "not IPv4"
		case n.Str("source/not") == "1", n.Str("destination/not") == "1":
			why = "negated source or destination: dmzd's port forward cannot negate a match"
		case n.Str("source/port") != "" && n.Str("source/port") != "any":
			why = "restricted to a source port: dmzd's port forward has no source port match"
		}
		if why == "" {
			if s := n.Str("source/network"); s != "" && s != "any" {
				if nets, ok := c.cidrs(s, 0); ok {
					from = nets
				} else {
					why = "the source `" + s + "` is not an IPv4 address, CIDR, or a host or network alias"
				}
			}
		}
		if why == "" {
			switch strings.ToLower(n.Str("protocol")) {
			case "tcp":
				protos = []string{"tcp"}
			case "udp":
				protos = []string{"udp"}
			case "tcp/udp":
				protos = []string{"tcp", "udp"}
			default:
				why = "protocol `" + n.Str("protocol") + "` is not tcp or udp"
			}
		}
		if why == "" {
			switch d := n.Str("destination/network"); d {
			case "wanip", "(self)", "any", "":
			default:
				if h, ok := c.hosts(d, 0); ok && len(h) == 1 {
					wanIP = h[0]
				} else {
					why = "the destination `" + d + "` is not the WAN address or one IPv4 address"
				}
			}
		}
		if why == "" {
			var ok bool
			if dports, ok = c.ports(n.Str("destination/port"), 0); !ok {
				why = "the destination port `" + n.Str("destination/port") + "` is not a port, a port range, a list of ports or a port alias"
			}
		}
		if why == "" {
			lports, why = c.localPorts(n.Str("local-port"), dports)
		}
		if why == "" {
			if h, ok := c.hosts(n.Str("target"), 0); ok && len(h) == 1 {
				to = h[0]
			} else {
				why = "the target `" + n.Str("target") + "` is not one IPv4 address or a one-host alias"
			}
		}
		if why == "" && !c.inLAN(to) && !c.inRoute(to) {
			why = "the target " + to + " is not on a directly attached LAN or behind a mapped static route"
		}
		if why == "" && wanIP != "" && !c.wanOwn[wanIP] {
			why = "the destination " + wanIP + " is not an address of this WAN" + map[bool]string{true: " that dmzd shares (ha.vip)", false: ""}[c.haOn]
		}
		if why != "" {
			c.rep.add(Unmapped, "port forward", "%q: %s", descr, why)
			continue
		}
		var fromV []any
		for _, p := range from {
			fromV = append(fromV, fromText(p))
		}
		for _, p := range protos {
			for i, dp := range dports {
				m := pyyaml.M("proto", p, "port", dp.value(), "to", to)
				if lports[i] != dp {
					m = append(m, pyyaml.KV{K: "to_port", V: lports[i].lo})
				}
				if wanIP != "" {
					m = append(m, pyyaml.KV{K: "wan_ip", V: wanIP})
				}
				if fromV != nil {
					m = append(m, pyyaml.KV{K: "from", V: fromV})
				}
				out = append(out, m)
			}
		}
		c.rep.add(Mapped, "port forward", "%q to %s: %d forward(s)", descr, to, len(protos)*len(dports))
	}
	if skipped > 0 {
		c.rep.add(Off, "port forward", "%d disabled forward(s) left out", skipped)
	}
	return out
}

// localPorts are the local ports a forward maps to, one per destination port (lp is local-port, "" for the same ports). A port range is forwarded to the
// same range (the schema has no to_port for a range), so a range needs a local range that is the same; the other cases as before.
func (c *conv) localPorts(lp string, dports []portSpec) ([]portSpec, string) {
	if lp == "" {
		return dports, ""
	}
	p, ok := c.ports(lp, 0)
	if !ok {
		return nil, "the local port `" + lp + "` is not a port, a port range or a port alias"
	}
	if slices.ContainsFunc(dports, func(x portSpec) bool { return x.hi != 0 }) {
		if slices.Equal(p, dports) {
			return p, ""
		}
		return nil, "a port range is forwarded to the same range: the local port must be that range (or left out)"
	}
	switch {
	case len(p) == len(dports):
		return p, ""
	case len(p) == 1:
		out := make([]portSpec, len(dports))
		for i := range out {
			out[i] = p[0]
		}
		return out, ""
	}
	return nil, "the destination and local port lists differ in length"
}

// snat maps outbound NAT rules (R-MIG-6, R-NAT-1..3): an IPv4 source that is a host, a CIDR or an alias leaves one IPv4 WAN address, to any destination
// or to one CIDR or host (`to`). A static-port rule keeps its source ports (`static_ports`, with `ports` when the rule names them). A rule that uses the
// interface address is not written (dmzd's default masquerade covers it). report-172: OPNsense keeps outbound NAT in two lists, the Source NAT
// list (`OPNsense/Firewall/Filter/snatrules`, which pf evaluates first) and the legacy one (`nat/outbound`); both are read, the Source NAT list
// first in its sequence order. report-173: a second entry with the same match (source, destination, ports) is the same translation when its
// address is the same (left out, said) and a conflict when it is not (the first wins, as in pf; a review row).
func (c *conv) snat(wan *iface) []any {
	var out []any
	if wan == nil {
		return nil
	}
	type src struct {
		n    *Node
		list string
	}
	var rules []src
	mvc, off := 0, 0
	for _, n := range bySequence(c.root.At("OPNsense/Firewall/Filter/snatrules").Children("rule"), func(n *Node) string { return n.Str("sequence") }) {
		if n.Str("enabled") == "0" {
			off++
			continue
		}
		rules = append(rules, src{mvcSNAT(n), "Source NAT"})
		mvc++
	}
	legacy := 0
	for _, n := range c.root.At("nat/outbound").Children("rule") {
		if n.Flag("disabled") {
			continue
		}
		rules = append(rules, src{n, "outbound"})
		legacy++
	}
	if off > 0 {
		c.rep.add(Off, "outbound NAT", "%d disabled Source NAT rule(s) in the export", off)
	}
	if mvc > 0 && legacy > 0 {
		c.rep.add(Review, "outbound NAT", "the export has both outbound NAT lists: %d Source NAT rule(s) (Firewall > NAT > Source NAT, read first, as pf does) "+
			"and %d legacy outbound rule(s) (Firewall > NAT > Outbound); check that the legacy rules are still meant", mvc, legacy)
	}
	seen := map[string]string{} // match key -> the wan_ip and the rule that pinned it
	for _, r := range rules {
		n := r.n
		if n.Str("nonat") == "1" || n.Flag("nonat") {
			c.rep.add(Unmapped, "outbound NAT", "%q: a do-not-translate exception (no NAT): dmzd's SNAT has no exception; traffic from this source follows the other rules and the default masquerade", n.Str("descr"))
			continue
		}
		if tp := n.Str("natport"); tp != "" && tp != "any" && c.samePorts(n, tp) {
			// the port is "translated" to itself: the source port is kept, which is what static ports say (a WireGuard endpoint behind
			// the box that keeps its address and port); the mapping below writes `static_ports` with the ports
			n = withStatic(n)
		} else if tp != "" && tp != "any" {
			c.rep.add(Unmapped, "outbound NAT", "%q: the translated port %s cannot be expressed (dmzd's SNAT changes the address only)", n.Str("descr"), tp)
			continue
		}
		t := n.Str("target")
		if t == "" {
			if n.Str("staticnatport") == "1" || n.Str("sourceport") != "" {
				// Q-FW-10: dmzd's masquerade has no randomisation flag, so it keeps a client's source port (pf randomises unless told
				// static-port); nothing is written, and the admin checks that the source is masqueraded at all
				c.rep.add(Review, "outbound NAT", "%q: static source ports on the WAN's own address: nothing to write, dmzd's default masquerade keeps "+
					"the source ports already (no port randomisation); check that the source is a LAN client network (a zone, a route's destination, "+
					"`remote_networks`), else it is not translated at all", n.Str("descr"))
			}
			continue
		}
		ms, srcs, why := c.snatRules(n, wan, t)
		if why != "" {
			c.rep.add(Unmapped, "outbound NAT", "%q: %s", n.Str("descr"), why)
			continue
		}
		var kept, same []string
		samePrev := ""
		for k, m := range ms {
			key := snatKey(m)
			if prev, ok := seen[key]; ok {
				pw, pd, _ := strings.Cut(prev, "|")
				if pw == t {
					same, samePrev = append(same, srcs[k]), pd
				} else {
					c.rep.add(Review, "outbound NAT", "%q: %s would leave as %s, but rule %q before it already sends it out as %s: the first rule wins, as on *Sense; this one is not written", n.Str("descr"), srcs[k], t, pd, pw)
				}
				continue
			}
			seen[key] = t + "|" + n.Str("descr")
			out = append(out, m)
			kept = append(kept, srcs[k])
		}
		if len(same) > 0 {
			c.rep.add(Mapped, "outbound NAT", "%q (%s list): %s leaves as %s already (rule %q): written once", n.Str("descr"), r.list, strings.Join(same, ", "), t, samePrev)
		}
		if len(kept) > 0 {
			c.rep.add(Mapped, "outbound NAT", "%q: %s leaves as %s", n.Str("descr"), strings.Join(kept, ", "), t)
		}
	}
	return out
}

// samePorts is whether an outbound rule's translated port (tp: a port, a range or a port alias) is its source port: the port is kept, not changed.
func (c *conv) samePorts(n *Node, tp string) bool {
	sp := n.Str("source/port")
	if sp == "" || sp == "any" {
		sp = n.Str("sourceport")
	}
	if sp == "" || sp == "any" {
		return false
	}
	a, ok1 := c.ports(sp, 0)
	b, ok2 := c.ports(tp, 0)
	if !ok1 || !ok2 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if fmt.Sprint(a[i].value()) != fmt.Sprint(b[i].value()) {
			return false
		}
	}
	return true
}

// withStatic is the rule with static source ports on and no translated port.
func withStatic(n *Node) *Node {
	out := &Node{Name: n.Name, Text: n.Text, Attr: n.Attr}
	for _, k := range n.Kids {
		if k.Name != "natport" && k.Name != "staticnatport" {
			out.Kids = append(out.Kids, k)
		}
	}
	out.Kids = append(out.Kids, &Node{Name: "staticnatport", Text: "1"})
	return out
}

// snatKey is what the validator pins once per SNAT entry: the source, the destination and the static ports (report-173).
func snatKey(m pyyaml.Map) string {
	var from, to, ports string
	for _, kv := range m {
		switch kv.K {
		case "from":
			from = fmt.Sprint(kv.V)
		case "to":
			to = fmt.Sprint(kv.V)
		case "ports":
			ports = fmt.Sprint(kv.V)
		}
	}
	if !strings.Contains(from, "/") {
		from += "/32"
	}
	return from + "|" + to + "|" + ports
}

// mvcSNAT is an OPNsense Source NAT rule (`OPNsense/Firewall/Filter/snatrules/rule`, flat fields) in the shape of a legacy outbound rule, so one
// mapping reads both (report-172): source_net/source_not/source_port, destination_net/destination_not/destination_port, target, target_port
// (natport), staticnatport, nonat, interface, ipprotocol, protocol, description.
func mvcSNAT(n *Node) *Node {
	kid := func(name, text string) *Node { return &Node{Name: name, Text: text} }
	part := func(name, net, not, port string) *Node {
		p := &Node{Name: name}
		switch strings.ToLower(net) {
		case "", "any":
			p.Kids = append(p.Kids, kid("any", "1"))
		default:
			p.Kids = append(p.Kids, kid("network", net))
		}
		if not == "1" {
			p.Kids = append(p.Kids, kid("not", "1"))
		}
		if port != "" {
			p.Kids = append(p.Kids, kid("port", port))
		}
		return p
	}
	out := &Node{Name: "rule"}
	for _, f := range [][2]string{{"interface", "interface"}, {"ipprotocol", "ipprotocol"}, {"protocol", "protocol"}, {"target", "target"},
		{"target_port", "natport"}, {"staticnatport", "staticnatport"}, {"nonat", "nonat"}, {"description", "descr"}} {
		if v := n.Str(f[0]); v != "" {
			out.Kids = append(out.Kids, kid(f[1], v))
		}
	}
	out.Kids = append(out.Kids, part("source", n.Str("source_net"), n.Str("source_not"), n.Str("source_port")),
		part("destination", n.Str("destination_net"), n.Str("destination_not"), n.Str("destination_port")))
	return out
}

// snatRules is one outbound rule as schema v2 SNAT entries, one per source network, or the reason it is not mapped (R-NAT-1..3).
func (c *conv) snatRules(n *Node, wan *iface, target string) (rules []pyyaml.Map, srcs []string, why string) {
	if i := n.Str("interface"); i != "" && i != wan.key {
		return nil, nil, "not on the WAN interface"
	}
	if ip := n.Str("ipprotocol"); ip != "" && ip != "inet" {
		return nil, nil, "not IPv4"
	}
	if n.Str("source/not") == "1" || n.Str("destination/not") == "1" {
		return nil, nil, "negated source or destination"
	}
	static := n.Str("staticnatport") == "1"
	proto := strings.ToLower(n.Str("protocol"))
	if proto != "" && proto != "any" && !(static && proto == "tcp/udp") {
		return nil, nil, "protocol `" + n.Str("protocol") + "` is not supported here (SNAT matches every protocol; static ports cover tcp/udp)"
	}
	t, err := netip.ParseAddr(target)
	if err != nil || !t.Is4() {
		return nil, nil, "the target `" + target + "` is not one IPv4 address"
	}
	if c.haOn && !c.wanOwn[t.String()] { // the validator wants a shared address under HA (Q-FW-3), as for a port forward
		return nil, nil, "the target " + t.String() + " is not an address of this WAN that dmzd shares (ha.vip)"
	}
	src, ok := c.cidrs(n.Str("source/network"), 0)
	if !ok {
		return nil, nil, "the source `" + n.Str("source/network") + "` is not an IPv4 address, CIDR, or a host or network alias"
	}
	type remoteSrc struct {
		zone string
		net  netip.Prefix
	}
	var remote []remoteSrc
	for _, s := range src {
		in := false
		for _, l := range append(append(append([]netip.Prefix{}, c.lanNets...), c.routeNets...), c.remoteAll()...) { // report-166: a network behind a LAN router too (R-NAT-7)
			if l.Bits() <= s.Bits() && l.Contains(s.Addr()) {
				in = true
			}
		}
		if !in {
			z, why := c.remoteZoneFor(s) // R-MIG-23: behind the routers BGP learns from
			if z == "" {
				return nil, nil, why
			}
			remote = append(remote, remoteSrc{z, s})
		}
	}
	defer func() { // the sources become remote networks only when the whole rule maps
		if why == "" {
			for _, r := range remote {
				c.commitRemote(r.zone, r.net, n.Str("descr"))
			}
		}
	}()
	if d := n.Str("destination/port"); d != "" && d != "any" {
		return nil, nil, "a destination port cannot be matched by SNAT (dmzd's SNAT matches the destination network only)"
	}
	var to netip.Prefix
	if d := n.Str("destination/network"); d != "" && d != "any" && n.Str("destination/any") != "1" {
		nets, ok := c.cidrs(d, 0)
		if !ok || len(nets) != 1 {
			return nil, nil, "the destination `" + d + "` is not one IPv4 address or CIDR"
		}
		to = nets[0]
	} else if n.Str("destination/any") != "1" {
		return nil, nil, "the destination is neither any nor a network"
	}
	var ports []portSpec
	if static {
		sp := n.Str("source/port")
		if sp == "" || sp == "any" {
			sp = n.Str("sourceport") // report-166: OPNsense's outbound NAT keeps the source port here, not under source/
		}
		if sp != "" && sp != "any" {
			p, ok := c.ports(sp, 0)
			if !ok {
				return nil, nil, "the source port `" + sp + "` is not a port, a port range or a port alias"
			}
			ports = p
		}
		if len(ports) == 0 && !(len(src) == 1 && src[0].Bits() == 32) {
			return nil, nil, "static source ports without named ports are migrated only when the source is one host"
		}
	}
	for _, s := range src {
		m := pyyaml.M("from", fromText(s), "wan_ip", t.String())
		if to.IsValid() {
			m = append(m, pyyaml.KV{K: "to", V: to.String()})
		}
		if static {
			m = append(m, pyyaml.KV{K: "static_ports", V: true})
			if len(ports) > 0 {
				pl := make([]any, len(ports))
				for i, p := range ports {
					pl[i] = p.value()
				}
				m = append(m, pyyaml.KV{K: "ports", V: pl})
			}
		}
		rules = append(rules, m)
		srcs = append(srcs, fromText(s))
	}
	return rules, srcs, ""
}

// dnsEnabled is whether the resolver (Unbound) ran: OPNsense `<unboundplus><general><enabled>`, pfSense an `<unbound><enable>` element (R-MIG-11).
func (c *conv) dnsEnabled() bool {
	return c.root.On("OPNsense/unboundplus/general/enabled") || c.root.At("unbound/enable") != nil
}

// hostOverride is one Unbound host override as either product writes it.
type hostOverride struct{ rr, name, domain, srv string }

// hostOverrides lists the enabled host overrides: OPNsense `<hosts><host>` (hostname, domain, rr, server), pfSense root `<unbound><hosts>` (host, domain, ip).
// R-MIG-9: Unbound host overrides; duplicate names merge
func (c *conv) hostOverrides() []hostOverride {
	var out []hostOverride
	if u := c.root.At("OPNsense/unboundplus"); u != nil {
		for _, h := range u.At("hosts").Children("host") {
			if h.Str("enabled") != "0" {
				rr := h.Str("rr")
				if h.Str("hostname") == "" {
					rr = "" // as before: an OPNsense override with no host name is counted as skipped
				}
				out = append(out, hostOverride{rr, h.Str("hostname"), h.Str("domain"), h.Str("server")})
			}
		}
	}
	for _, h := range c.root.At("unbound").Children("hosts") {
		rr := "A"
		if a, err := netip.ParseAddr(h.Str("ip")); err != nil || a.Is6() {
			rr = "AAAA"
			if err != nil {
				rr = "?"
			}
		}
		out = append(out, hostOverride{rr, h.Str("host"), h.Str("domain"), h.Str("ip")})
	}
	return out
}

func (c *conv) dns() pyyaml.Map {
	var hosts []any
	if !c.dnsEnabled() {
		return nil
	}
	skipped := 0
	idx := map[string]int{} // one entry per name, several addresses (the validator refuses a name listed twice)
	for _, h := range append(c.hostOverrides(), c.hostAliases()...) {
		rr, name, srv := h.rr, h.name, h.srv
		if rr != "A" && rr != "AAAA" || srv == "" {
			skipped++
			continue
		}
		if name == "*" || name == "@" {
			name = ""
		}
		fq := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(name+"."+h.domain, "."), "."))
		if !dnsNameRE.MatchString(fq) {
			c.rep.add(Unmapped, "dns", "host override %q is not a valid DNS name (underscores or empty labels): not migrated", fq)
			continue
		}
		if k, dup := idx[fq]; dup {
			e := hosts[k].(pyyaml.Map)
			switch v := e[1].V.(type) {
			case string:
				if v != srv {
					e[1].V = []any{v, srv}
				}
			case []any:
				if !slices.Contains(v, any(srv)) {
					e[1].V = append(v, srv)
				}
			}
			continue
		}
		idx[fq] = len(hosts)
		hosts = append(hosts, pyyaml.M("name", fq, "address", srv))
	}
	if skipped > 0 {
		c.rep.add(Unmapped, "dns", "%d Unbound host override(s) that are not A or AAAA records", skipped)
	}
	zones, upstream := c.dnsForwards()
	c.dnsUnmapped()
	ov := pyyaml.Map{}
	if len(hosts) > 0 {
		c.rep.add(Mapped, "dns", "%d Unbound host override(s) and alias(es) as `dns.overrides.hosts`", len(hosts))
		ov = append(ov, pyyaml.KV{K: "hosts", V: hosts})
	}
	if len(zones) > 0 {
		ov = append(ov, pyyaml.KV{K: "zones", V: zones})
	}
	out := pyyaml.Map{}
	if upstream != nil {
		out = append(out, pyyaml.KV{K: "upstream", V: upstream})
	}
	if len(ov) > 0 {
		out = append(out, pyyaml.KV{K: "overrides", V: ov})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *conv) inLAN(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range c.lanNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var dnsNameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// bySequence is OPNsense's order of its MVC filter rules: by `sequence`, ascending, equal ones in the export's order (report-169: the export's
// XML order is not the evaluation order). When a rule has no readable sequence the export's order is kept.
func bySequence[T any](rules []T, seq func(T) string) []T {
	keys := make([]int, len(rules))
	for i, r := range rules {
		n, err := strconv.Atoi(strings.TrimSpace(seq(r)))
		if err != nil {
			return rules
		}
		keys[i] = n
	}
	idx := make([]int, len(rules))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return keys[idx[a]] < keys[idx[b]] })
	out := make([]T, len(rules))
	for i, j := range idx {
		out[i] = rules[j]
	}
	return out
}
