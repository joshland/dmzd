// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// Unbound's host aliases, domain overrides and query forwarding, as both products write them (R-MIG-25).

// hostAliases are the enabled Unbound host aliases, each with the record and address of the host override it names: OPNsense
// `<unboundplus><aliases><alias>` (host: the override's uuid), pfSense `<unbound><hosts><aliases><item>` inside the override.
func (c *conv) hostAliases() []hostOverride {
	var out []hostOverride
	if u := c.root.At("OPNsense/unboundplus"); u != nil {
		byUUID := map[string]*Node{}
		for _, h := range u.At("hosts").Children("host") {
			byUUID[h.Attr["uuid"]] = h
		}
		for _, a := range u.At("aliases").Children("alias") {
			if a.Str("enabled") == "0" {
				continue
			}
			h := byUUID[a.Str("host")]
			if h == nil || h.Str("enabled") == "0" {
				c.rep.add(Unmapped, "dns", "host alias %q names a host override that is not in the export or is disabled: not migrated", a.Str("hostname")+"."+a.Str("domain"))
				continue
			}
			rr := h.Str("rr")
			if a.Str("hostname") == "" {
				rr = ""
			}
			out = append(out, hostOverride{rr, a.Str("hostname"), a.Str("domain"), h.Str("server")})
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
		for _, it := range h.At("aliases").Children("item") {
			if it.Str("host") == "" && it.Str("domain") == "" {
				continue
			}
			out = append(out, hostOverride{rr, it.Str("host"), it.Str("domain"), h.Str("ip")})
		}
	}
	return out
}

// dnsForward is one Unbound forwarding entry: a domain ("" for every query), its server and port, and how it forwards.
type dnsForward struct {
	domain, server, port, descr string
	tls, first, tcp             bool
}

// splitServer reads `ip`, `ip@port` (pfSense, Unbound) or `ip#port`.
func splitServer(s string) (ip, port string) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexAny(s, "@#"); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func (c *conv) dnsForwardEntries() []dnsForward {
	var out []dnsForward
	if u := c.root.At("OPNsense/unboundplus"); u != nil {
		for _, d := range u.At("dots").Children("dot") { // Query Forwarding and DNS over TLS (OPNsense 23.7 and later)
			if d.Str("enabled") == "0" {
				continue
			}
			ip, port := splitServer(d.Str("server"))
			if p := strings.TrimSpace(d.Str("port")); p != "" {
				port = p
			}
			out = append(out, dnsForward{domain: d.Str("domain"), server: ip, port: port, descr: d.Str("description"),
				tls: d.Str("type") == "dot", first: d.On("forward_first"), tcp: d.On("forward_tcp_upstream")})
		}
		for _, d := range u.At("domains").Children("domain") { // Domain Overrides (before 23.7)
			if d.Str("enabled") == "0" {
				continue
			}
			ip, port := splitServer(d.Str("server"))
			out = append(out, dnsForward{domain: d.Str("domain"), server: ip, port: port, descr: d.Str("description")})
		}
	}
	for _, d := range c.root.At("unbound").Children("domainoverrides") { // pfSense
		ip, port := splitServer(d.Str("ip"))
		out = append(out, dnsForward{domain: d.Str("domain"), server: ip, port: port, descr: d.Str("descr"), tls: d.Flag("forward_tls_upstream")})
	}
	return out
}

// ownAddrs are the addresses of the box itself in the export: its interfaces and its virtual IPs. A forward to one of them would send dmzd's
// resolver to itself.
func (c *conv) ownAddrs() map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	for _, i := range c.ifaces {
		if i.addr.IsValid() {
			own[i.addr.Addr()] = true
		}
	}
	for _, v := range c.root.At("virtualip").Children("vip") {
		if a, err := netip.ParseAddr(v.Str("subnet")); err == nil {
			own[a] = true
		}
	}
	return own
}

// dnsForwards maps Unbound's forwarding entries: a domain becomes a `dns.overrides.zones` forward zone (its servers in the export's order, several
// entries of one domain merged), the entries without a domain become `dns.upstream` in forward mode. An entry that cannot be written exactly is
// listed with the reason and leaves its domain out (R-MIG-4, R-MIG-25).
func (c *conv) dnsForwards() (zones []any, upstream pyyaml.Map) {
	own := c.ownAddrs()
	type zone struct {
		servers      []any
		first, notFi bool
		tcp, bad     bool
		descr        string
	}
	byDomain := map[string]*zone{}
	var order []string
	for _, f := range c.dnsForwardEntries() {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.domain), "."))
		what := "the forwarding of every query"
		if d != "" {
			what = "the domain override `" + d + "`"
		}
		z := byDomain[d]
		if z == nil {
			z = &zone{descr: f.descr}
			byDomain[d] = z
			order = append(order, d)
		}
		a, err := netip.ParseAddr(f.server)
		switch {
		case f.tls:
			c.rep.add(Unmapped, "dns", "%s to %s uses DNS over TLS: dmzd forwards plain DNS only; not migrated", what, f.server)
			z.bad = true
		case err != nil:
			c.rep.add(Unmapped, "dns", "%s: the server `%s` is not an IP address; not migrated", what, f.server)
			z.bad = true
		case f.port != "" && f.port != "53":
			c.rep.add(Unmapped, "dns", "%s to %s uses port %s: dmzd forwards to port 53 only; not migrated", what, a, f.port)
			z.bad = true
		case own[a]:
			c.rep.add(Unmapped, "dns", "%s to %s: that is an address of the box itself (the resolver would ask itself); not migrated, give the server that answers for it", what, a)
			z.bad = true
		case d != "" && !dnsNameRE.MatchString(d):
			c.rep.add(Unmapped, "dns", "%s is not a valid DNS name: not migrated", what)
			z.bad = true
		default:
			if !containsAny(z.servers, a.String()) {
				z.servers = append(z.servers, a.String())
			}
			if f.first {
				z.first = true
			} else {
				z.notFi = true
			}
			z.tcp = z.tcp || f.tcp
		}
	}
	for _, d := range order {
		z := byDomain[d]
		if z.bad || len(z.servers) == 0 {
			if len(z.servers) > 0 {
				c.rep.add(Unmapped, "dns", "%s: left out as a whole, since one of its servers could not be written", map[bool]string{true: "the forwarding of every query", false: "the domain override `" + d + "`"}[d == ""])
			}
			continue
		}
		if z.tcp {
			c.rep.add(Review, "dns", "%s forwarded over TCP in the export: dmzd forwards over UDP (TCP when an answer is truncated)", nonEmpty(d, "every query"))
		}
		if d == "" {
			upstream = pyyaml.M("mode", "forward", "servers", z.servers)
			c.rep.add(Mapped, "dns", "Unbound forwarding of every query to %s as `dns.upstream` in forward mode", joinAny(z.servers))
			if z.first {
				c.rep.add(Review, "dns", "the export falls back to recursion when the forwarders fail (forward first): dmzd's `upstream.mode: forward` does not; set `mode: recurse` to keep resolving without them")
			}
			continue
		}
		m := pyyaml.M("zone", d, "forward", z.servers)
		switch {
		case z.first && !z.notFi:
			m = append(m, pyyaml.KV{K: "on_failure", V: "recurse"})
			c.rep.add(Review, "dns", "`%s`: forward first in the export is `on_failure: recurse`: dmzd recurses when no forwarder of the zone is up, Unbound when a forwarded query fails", d)
		case z.first:
			c.rep.add(Review, "dns", "`%s`: only some of its entries fall back to recursion in the export: written without `on_failure: recurse`", d)
		}
		zones = append(zones, m)
		c.rep.add(Mapped, "dns", "domain override `%s` to %s as a forward zone (`dns.overrides.zones`)", d, joinAny(z.servers))
	}
	return zones, upstream
}

// dnsUnmapped lists the parts of Unbound's setup that have no dmzd equivalent, only where the export uses them.
func (c *conv) dnsUnmapped() {
	if c.root.On("OPNsense/unboundplus/forwarding/enabled") || c.root.Flag("unbound/forwarding") {
		c.rep.add(Unmapped, "dns", "Unbound sends every query to the system's name servers (Use System Nameservers / forwarding mode): not migrated; dmzd recurses itself unless `dns.upstream` names servers")
	}
	if u := c.root.At("OPNsense/unboundplus/dnsbl"); u != nil && (u.On("enabled") || !emptyNode(u) && u.Str("enabled") != "0") {
		c.rep.add(Unmapped, "dns", "Unbound blocklists (DNSBL): not migrated; dmzd blocks a name with a zone override `action: nxdomain` (`dns.overrides.zones`)")
	}
	if n := len(c.root.At("OPNsense/unboundplus/acls").Children("acl")) + len(c.root.At("unbound").Children("acls")); n > 0 {
		c.rep.add(Unmapped, "dns", "%d Unbound access list(s): not migrated; dmzd answers the networks of its client zones (R-DNS-7)", n)
	}
}

func containsAny(l []any, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func joinAny(l []any) string {
	s := make([]string, len(l))
	for i, x := range l {
		s[i], _ = x.(string)
	}
	return strings.Join(s, ", ")
}

func nonEmpty(s, alt string) string {
	if s == "" {
		return alt
	}
	return "`" + s + "`"
}
