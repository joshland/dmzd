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

func (c *conv) readAliases() {
	c.aliases = map[string]*Node{}
	for _, a := range c.root.At("OPNsense/Firewall/Alias/aliases").Children("alias") {
		if a.On("enabled") || a.Child("enabled") == nil {
			c.aliases[a.Str("name")] = a
		}
	}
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
	for _, e := range strings.Fields(al.Str("content")) {
		h, ok := c.hosts(e, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, h...)
	}
	return out, len(out) > 0
}

// ports resolves a port number or a port alias to single ports. A range ("1000:2000") or an unknown name is not ok.
func (c *conv) ports(s string, depth int) (out []int, ok bool) {
	s = strings.TrimSpace(s)
	if n, err := strconv.Atoi(s); err == nil {
		return []int{n}, n >= 1 && n <= 65535
	}
	al := c.aliases[s]
	if al == nil || depth > 4 || al.Str("type") != "port" {
		return nil, false
	}
	for _, e := range strings.Fields(al.Str("content")) {
		p, ok := c.ports(e, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, p...)
	}
	return out, len(out) > 0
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
	fw = append(fw, pyyaml.KV{K: "wan_to_local", V: []any{}})
	if !c.root.On("system/ssh/enabled") {
		c.rep.add(Review, "firewall", "ssh was not enabled in the export: `ssh` is still listed in `lan_to_local` because the lock-out guard needs one zone that admits it (Q-FW-1)")
	}
	// dhcp is not here: a zone with DHCP gets its own `to_local` (the validator wants a range wherever the service is admitted).
	fw = append(fw, pyyaml.KV{K: "lan_to_local", V: c.baseLocal()})
	if pf := c.portForwards(wan); len(pf) > 0 {
		fw = append(fw, pyyaml.KV{K: "port_forwards", V: pf})
	}
	if sn := c.snat(wan); len(sn) > 0 {
		fw = append(fw, pyyaml.KV{K: "snat", V: sn})
	}
	c.otherRules()
	return fw
}

// lanAllowAll finds the default "LAN to any" pass rule (R-MIG-6): enabled, pass, on a LAN interface, any protocol, source any or the LAN net, destination any, no gateway.
func (c *conv) lanAllowAll(lans []*iface) bool {
	for _, r := range c.root.At("OPNsense/Firewall/Filter/rules").Children("rule") {
		if r.Str("enabled") == "0" || r.Str("action") != "pass" || r.Str("gateway") != "" || r.Str("destination_not") == "1" || r.Str("source_not") == "1" {
			continue
		}
		if p := strings.ToLower(r.Str("protocol")); p != "" && p != "any" {
			continue
		}
		if d := r.Str("direction"); d != "" && d != "in" {
			continue
		}
		if ip := r.Str("ipprotocol"); ip != "" && ip != "inet" && ip != "inet46" {
			continue
		}
		if s := r.Str("source_net"); s != "any" && s != "" && s != "lan" {
			continue
		}
		if d := r.Str("destination_net"); d != "any" && d != "" {
			continue
		}
		for _, ifc := range strings.Split(r.Str("interface"), ",") {
			for _, l := range lans {
				if strings.TrimSpace(ifc) == l.key {
					c.consumed[r] = true // it is now `lan_to_wan: allow`, not a rule left over
					return true
				}
			}
		}
	}
	return false
}

// baseLocal is what the box offers its LANs: ping, ssh (the lock-out guard, Q-FW-1) and DNS when Unbound ran.
func (c *conv) baseLocal() []any {
	l := []any{"icmp", "ssh"}
	if c.root.On("OPNsense/unboundplus/general/enabled") {
		l = append(l, "dns")
	}
	return l
}

func (c *conv) portForwards(wan *iface) []any {
	var out []any
	if wan == nil {
		return nil
	}
	skipped := 0
	for _, n := range c.root.At("nat").Children("rule") {
		descr := n.Str("descr")
		if n.Str("disabled") == "1" {
			skipped++
			continue
		}
		why := ""
		var wanIP string
		var protos []string
		var dports, lports []int
		var to string
		switch {
		case n.Str("nordr") == "1":
			why = "a no-redirect rule"
		case n.Str("interface") != wan.key:
			why = "not on the WAN interface (NAT reflection or another interface)"
		case n.Str("ipprotocol") != "" && n.Str("ipprotocol") != "inet":
			why = "not IPv4"
		case n.Str("source/network") != "" && n.Str("source/network") != "any", n.Str("source/not") == "1", n.Str("destination/not") == "1":
			why = "restricted to a source or negated: dmzd's port forward has no source filter, so mapping it would open more than it did"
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
				why = "the destination port `" + n.Str("destination/port") + "` is not a port, a list of ports or a port alias (ranges are not migrated)"
			}
		}
		if why == "" {
			if lp := n.Str("local-port"); lp == "" {
				lports = dports
			} else if p, ok := c.ports(lp, 0); !ok {
				why = "the local port `" + lp + "` is not a port or a port alias"
			} else if len(p) == len(dports) {
				lports = p
			} else if len(p) == 1 {
				lports = make([]int, len(dports))
				for i := range lports {
					lports[i] = p[0]
				}
			} else {
				why = "the destination and local port lists differ in length"
			}
		}
		if why == "" {
			if h, ok := c.hosts(n.Str("target"), 0); ok && len(h) == 1 {
				to = h[0]
			} else {
				why = "the target `" + n.Str("target") + "` is not one IPv4 address or a one-host alias"
			}
		}
		if why == "" && !c.inLAN(to) {
			why = "the target " + to + " is not on a directly attached LAN (it is behind a static route): dmzd v1 forwards to its own LAN zones only"
		}
		if why == "" && wanIP != "" && !c.wanOwn[wanIP] {
			why = "the destination " + wanIP + " is not an address of this WAN" + map[bool]string{true: " that dmzd shares (ha.vip)", false: ""}[c.haOn]
		}
		if why != "" {
			c.rep.add(Unmapped, "port forward", "%q: %s", descr, why)
			continue
		}
		for _, p := range protos {
			for i, dp := range dports {
				m := pyyaml.M("proto", p, "port", dp, "to", to)
				if lports[i] != dp {
					m = append(m, pyyaml.KV{K: "to_port", V: lports[i]})
				}
				if wanIP != "" {
					m = append(m, pyyaml.KV{K: "wan_ip", V: wanIP})
				}
				out = append(out, m)
			}
		}
		c.rep.add(Mapped, "port forward", "%q to %s: %d forward(s)", descr, to, len(protos)*len(dports))
	}
	if skipped > 0 {
		c.rep.add(Mapped, "port forward", "%d disabled forward(s) left out", skipped)
	}
	return out
}

// snat maps an outbound NAT rule that pins one IPv4 source to one WAN address. Rules that use the interface address are the default and are not listed.
func (c *conv) snat(wan *iface) []any {
	var out []any
	for _, n := range c.root.At("nat/outbound").Children("rule") {
		if n.Str("disabled") == "1" {
			continue
		}
		t := n.Str("target")
		if t == "" {
			if n.Str("staticnatport") == "1" || n.Str("sourceport") != "" {
				c.rep.add(Unmapped, "outbound NAT", "%q: static source ports are not supported", n.Str("descr"))
			}
			continue
		}
		src, ok := c.hosts(n.Str("source/network"), 0)
		a, err := netip.ParseAddr(t)
		if !ok || len(src) != 1 || err != nil || !a.Is4() || n.Str("destination/any") != "1" {
			c.rep.add(Unmapped, "outbound NAT", "%q: only one IPv4 source pinned to one IPv4 WAN address, to any destination, is migrated", n.Str("descr"))
			continue
		}
		out = append(out, pyyaml.M("from", src[0], "wan_ip", a.String()))
		c.rep.add(Mapped, "outbound NAT", "%q: %s leaves as %s", n.Str("descr"), src[0], a)
	}
	return out
}

// otherRules lists the enabled filter rules, which dmzd v1 cannot express (R-MIG-6): the report gives interface, action and description.
func (c *conv) otherRules() {
	per := map[string]int{}
	var detail []string
	for _, r := range c.root.At("OPNsense/Firewall/Filter/rules").Children("rule") {
		if r.Str("enabled") == "0" || c.consumed[r] {
			continue
		}
		for _, i := range strings.Split(r.Str("interface"), ",") {
			per[strings.TrimSpace(i)]++
		}
		detail = append(detail, fmt.Sprintf("%s %s %s: %s", r.Str("interface"), r.Str("action"), strings.ToLower(r.Str("protocol")), r.Str("description")))
	}
	if len(detail) == 0 {
		return
	}
	keys := make([]string, 0, len(per))
	for k := range per {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var counts []string
	for _, k := range keys {
		counts = append(counts, fmt.Sprintf("%s %d", k, per[k]))
	}
	c.rep.add(Unmapped, "filter rules", "%d enabled rule(s) (%s) are not migrated; dmzd's v1 firewall is a zone matrix with services, port forwards and pinholes. Review each and add `firewall.zones`, `inbound` or a VPN policy by hand:\n%s", len(detail), strings.Join(counts, ", "), strings.Join(detail, "\n"))
}

func (c *conv) dns() pyyaml.Map {
	var hosts []any
	u := c.root.At("OPNsense/unboundplus")
	if u == nil || !u.On("general/enabled") {
		return nil
	}
	skipped := 0
	idx := map[string]int{} // one entry per name, several addresses (the validator refuses a name listed twice)
	for _, h := range u.At("hosts").Children("host") {
		if h.Str("enabled") == "0" {
			continue
		}
		rr, name, srv := h.Str("rr"), h.Str("hostname"), h.Str("server")
		if rr != "A" && rr != "AAAA" || name == "" || srv == "" {
			skipped++
			continue
		}
		if name == "*" || name == "@" {
			name = ""
		}
		fq := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(name+"."+h.Str("domain"), "."), "."))
		if !dnsNameRE.MatchString(fq) {
			c.rep.add(Unmapped, "dns", "host override %q is not a valid DNS name (underscores or empty labels): not migrated", fq)
			continue
		}
		if k, dup := idx[fq]; dup {
			e := hosts[k].(pyyaml.Map)
			switch v := e[1].V.(type) {
			case string:
				e[1].V = []any{v, srv}
			case []any:
				e[1].V = append(v, srv)
			}
			continue
		}
		idx[fq] = len(hosts)
		hosts = append(hosts, pyyaml.M("name", fq, "address", srv))
	}
	if skipped > 0 {
		c.rep.add(Unmapped, "dns", "%d Unbound host override(s) that are not A or AAAA records", skipped)
	}
	if len(hosts) == 0 {
		return nil
	}
	c.rep.add(Mapped, "dns", "%d Unbound host override(s) as `dns.overrides.hosts`", len(hosts))
	c.rep.add(Unmapped, "dns", "Unbound forwarding, DNS over TLS, blocklists, ACLs and domain overrides are not migrated")
	return pyyaml.M("overrides", pyyaml.M("hosts", hosts))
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
