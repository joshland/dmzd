// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// dnsdist, the client-facing DNS front (R-DNS-1 to R-DNS-17, R-LOG-5, R-LOG-6).
const (
	dnsdistData    = "/etc/dmz/dns-overrides.lua"
	dnsdistLeases  = "/etc/dmz/dns-leases.lua"
	dnsdistClient  = "/etc/dmz/dns-client.lua"
	dnsdistKey     = "/etc/dmz/dns-console.key"
	dnsdistDropin  = "/etc/systemd/system/dnsdist.service.d/dmz-logns.conf"
	dnsdistJournal = "/etc/systemd/journald@dmz-dns.conf"
	dnsdistService = "dnsdist.service"
	dnsdistConsole = "127.0.0.1:5199"
	dnsdistBackend = "127.0.0.1:5301"
	dnsdistIdent   = "dmz-dns"
	dnsHealthName  = "dmz-health.invalid"
)

// R-DNS-22: both nodes of a pair render the same dnsdist files; nothing here depends on the role
func init() { Register("dnsdist", renderDnsdist) }

// dnsdistClientLua is dns-client.lua (R-DNS-5): the console settings, no secret in it.
const dnsdistClientLua = `-- dmzd: lets ` + "`dnsdist -c`" + ` reach the console (the key is in ` + dnsdistKey + `, root only).
local kf = io.open("` + dnsdistKey + `")
if kf then setKey(kf:read("*l")); kf:close() end
controlSocket("` + dnsdistConsole + `")
`

// ---- Lua literals (R-DNS-6) ----

// luaMap is a Lua table with string keys; the writer sorts the keys, as the formula does.
type luaMap map[string]any

// luaStr is a Lua string literal: backslash, double quote and newline are escaped.
func luaStr(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// luaVal writes a value as the formula's lua() does: scalars inline, lists of scalars on one line, other containers one item per line.
func luaVal(v any, indent int) string {
	pad := strings.Repeat("  ", indent+1)
	switch x := v.(type) {
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return fmt.Sprint(x)
	case string:
		return luaStr(x)
	case []string:
		a := make([]any, len(x))
		for i, s := range x {
			a[i] = s
		}
		return luaVal(a, indent)
	case []luaMap:
		a := make([]any, len(x))
		for i, s := range x {
			a[i] = s
		}
		return luaVal(a, indent)
	case []any:
		if len(x) == 0 {
			return "{}"
		}
		scalar := true
		for _, e := range x {
			switch e.(type) {
			case luaMap, []any, []string, []luaMap:
				scalar = false
			}
		}
		if scalar {
			parts := make([]string, len(x))
			for i, e := range x {
				parts[i] = luaVal(e, 0)
			}
			return "{" + strings.Join(parts, ", ") + "}"
		}
		var b strings.Builder
		b.WriteString("{\n")
		for _, e := range x {
			b.WriteString(pad + luaVal(e, indent+1) + ",\n")
		}
		b.WriteString(strings.Repeat("  ", indent) + "}")
		return b.String()
	case luaMap:
		if len(x) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "%s[%s] = %s,\n", pad, luaStr(k), luaVal(x[k], indent+1))
		}
		b.WriteString(strings.Repeat("  ", indent) + "}")
		return b.String()
	}
	panic(fmt.Sprintf("render: cannot write %T as Lua", v))
}

// ---- the data (R-DNS-6 to R-DNS-10) ----

func dnsLans(m *model.Model) []*model.Lan {
	var out []*model.Lan
	for _, l := range m.Lans {
		if l.Dns.Enabled {
			out = append(out, l)
		}
	}
	return out
}

func addrStrings(l []netip.Addr) []string {
	out := []string{}
	for _, a := range l {
		out = append(out, a.String())
	}
	return out
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// dnsdistZones is who may ask (R-DNS-7): the clients of every zone with DNS on, then the tunnels that have `dns:`.
func dnsdistZones(m *model.Model) []luaMap {
	out := []luaMap{}
	for _, l := range dnsLans(m) {
		nets := []string{}
		for _, n := range m.ClientNets(l) { // R-DHCP-12, R-NAT-7: relay subnet clients and the zone's remote networks are handed this resolver
			nets = append(nets, n.String())
		}
		if l.IPv6 != nil {
			nets = append(nets, l.IPv6.Prefix.String())
		}
		for _, r := range m.Routes { // report-65: an IPv6 network routed behind the zone is a legal source on it (R-RT-7), so its clients may ask too
			if r.Zone == l.Zone && r.To.Addr().Is6() {
				nets = append(nets, r.To.String())
			}
		}
		if z := m.PDFor(l); z != nil && z.Dns { // the delegated prefix is not known until the lease: the global unicast range, kept out of reach of the WAN by the input chain
			nets = append(nets, "2000::/3")
		}
		out = append(out, luaMap{"name": l.Zone, "nets": nets, "policy": l.Dns.Policy, "log": l.Dns.QueryLog})
	}
	for _, t := range m.Tunnels() {
		if len(t.Dns) > 0 {
			out = append(out, luaMap{"name": t.Name, "nets": []string{t.Addr.Net.String()}, "policy": "full", "log": false})
		}
	}
	return out
}

// dnsName is one answered name; dnsNames keeps Python dict order (a later entry replaces the value, not the position).
type dnsName struct {
	name    string
	a, aaaa []string
	only    []string
}
type dnsNames struct {
	order []string
	by    map[string]*dnsName
}

func (n *dnsNames) set(e *dnsName) {
	if _, ok := n.by[e.name]; !ok {
		n.order = append(n.order, e.name)
	}
	n.by[e.name] = e
}

// dnsdistHosts is R-DNS-8: the box's own name and the DHCP reservations of each zone, then the host overrides, which win.
func dnsdistHosts(m *model.Model) *dnsNames {
	names := &dnsNames{by: map[string]*dnsName{}}
	for _, l := range dnsLans(m) {
		if l.Domain == nil || *l.Domain == "" {
			continue
		}
		// the box by its short name: the LAN has its own domain (R-VAL-20, Q-CFG-16)
		names.set(&dnsName{name: m.ShortHostname() + "." + *l.Domain + ".", a: []string{l.ServiceIP().String()}, aaaa: []string{}, only: []string{}})
		for _, r := range l.Dhcp.Reservations {
			if r.Hostname != nil && *r.Hostname != "" {
				names.set(&dnsName{name: *r.Hostname + "." + *l.Domain + ".", a: []string{r.IP.String()}, aaaa: []string{}, only: []string{}})
			}
		}
	}
	for _, h := range m.DnsConf.Hosts {
		e := &dnsName{name: h.Name, a: []string{}, aaaa: []string{}, only: nonNil(h.Only)}
		for _, a := range h.Addrs {
			if a.Is4() {
				e.a = append(e.a, a.String())
			} else {
				e.aaaa = append(e.aaaa, a.String())
			}
		}
		names.set(e)
	}
	return names
}

// reversePointer is Python's ipaddress reverse_pointer.
func reversePointer(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0xf), fmt.Sprintf("%x", b[i]>>4))
	}
	return strings.Join(parts, ".") + ".ip6.arpa"
}

// dnsdistPtrs is R-DNS-9: every name without `only` gets a PTR for each of its addresses; the first name wins.
func dnsdistPtrs(names *dnsNames) luaMap {
	out := luaMap{}
	for _, n := range names.order {
		e := names.by[n]
		if len(e.only) > 0 {
			continue
		}
		for _, a := range append(append([]string{}, e.a...), e.aaaa...) {
			p := reversePointer(netip.MustParseAddr(a)) + "."
			if _, ok := out[p]; !ok {
				out[p] = n
			}
		}
	}
	return out
}

// dnsdistRoutes is R-DNS-10 and R-DNS-15: the zone routes.
func dnsdistRoutes(m *model.Model) []luaMap {
	out := []luaMap{}
	for _, z := range m.DnsConf.Zones {
		e := luaMap{"zone": z.Zone, "only": nonNil(z.Only)}
		if z.Action != nil && *z.Action != "" {
			e["action"] = *z.Action
			if *z.Action == "address" {
				e["address"] = z.Address.String()
			}
		} else {
			e["forward"] = addrStrings(z.Forward)
			e["on_failure"] = z.OnFailure
			if z.Via != nil && *z.Via != "" {
				e["via"] = *z.Via
				// a packet into a tunnel namespace must leave with an address the far end routes back: the box's own LAN address
				src := m.Lan0().Addr.Addr
				if z.Source != nil {
					src = *z.Source
				}
				e["source"] = src.String()
			}
		}
		out = append(out, e)
	}
	return out
}

func dnsdistLeaseDomains(m *model.Model) []luaMap {
	out := []luaMap{}
	for _, l := range dnsLans(m) {
		if l.Dns.RegisterLeases && l.Domain != nil && *l.Domain != "" {
			out = append(out, luaMap{"domain": *l.Domain + ".", "zone": l.Zone})
		}
	}
	return out
}

// dnsdistDataFile is dns-overrides.lua (R-DNS-6).
func dnsdistDataFile(m *model.Model) string {
	names := dnsdistHosts(m)
	hosts := luaMap{}
	for n, e := range names.by {
		hosts[n] = luaMap{"a": e.a, "aaaa": e.aaaa, "only": e.only}
	}
	d := []struct {
		k string
		v any
	}{{"zones", dnsdistZones(m)}, {"hosts", hosts}, {"ptr", dnsdistPtrs(names)}, {"routes", dnsdistRoutes(m)}, {"lease_domains", dnsdistLeaseDomains(m)}}
	var b strings.Builder
	b.WriteString("-- dmzd from /etc/dmz/gateway.yml - do not edit.\n" +
		"-- Read by dnsdist's dmzReload(); a change here is applied without a restart.\n" +
		"return {\n")
	for _, e := range d {
		fmt.Fprintf(&b, "  %s = %s,\n", e.k, luaVal(e.v, 1))
	}
	b.WriteString("}\n")
	return b.String()
}

// dnsdistRetainHours is the journal retention of the query log (R-LOG-6): dns.log.retain, else the longest zone retention, else 14 days.
func dnsdistRetainHours(m *model.Model) int {
	if m.DnsConf.Retain != nil && *m.DnsConf.Retain != "" {
		return model.Dns{QueryLogRetain: *m.DnsConf.Retain}.RetainHours()
	}
	best := 0
	for _, l := range dnsLans(m) {
		if l.Dns.QueryLog && l.Dns.RetainHours() > best {
			best = l.Dns.RetainHours()
		}
	}
	if best == 0 {
		return 14 * 24
	}
	return best
}

func dnsdistLogOn(m *model.Model) bool {
	for _, z := range dnsdistZones(m) {
		if z["log"] == true {
			return true
		}
	}
	return false
}

// dnsdistKnotServer is the one backend of R-DNS-3 item 5: Knot Resolver on loopback; the health name is answered by Knot itself.
const dnsdistKnotServer = `newServer({address = "%(backend)s", pool = "rec", name = "resolver",
           checkName = "%(health)s.", checkType = "A", checkInterval = 2, checkTimeout = 1500, maxCheckFailures = 2})
`

const (
	dnsdistKnotComment    = "-- dnsdist is the only daemon clients talk to; Knot Resolver (127.0.0.1:5301) is its private backend.\n"
	dnsdistForwardComment = "-- dnsdist is the only daemon clients talk to; it forwards to the upstream servers below (no Knot Resolver on this distribution, R-DNS-31).\n"
)

// dnsdistForwardServers is the backend of R-DNS-31: one server in the pool `rec` per upstream address, port 53. The upstream is dns.upstream.servers
// (or the older per-LAN forwarders, as R-DNS-20 reads them); with none, wan.dns, the servers the box itself uses. The health check asks the root
// NS set, which any forwarder answers: there is no Knot to answer a private name.
func dnsdistForwardServers(m *model.Model) string {
	addrs := m.DnsConf.Servers
	if len(addrs) == 0 && m.Wan != nil {
		addrs = m.Wan.Dns
	}
	var b strings.Builder
	for i, a := range addrs {
		hp := a.String() + ":53"
		if a.Is6() {
			hp = "[" + a.String() + "]:53"
		}
		fmt.Fprintf(&b, "newServer({address = %q, pool = \"rec\", name = \"upstream%d\",\n           checkName = \".\", checkType = \"NS\", checkInterval = 2, checkTimeout = 1500, maxCheckFailures = 2})\n", hp, i+1)
	}
	if b.Len() == 0 {
		return "-- no upstream server is configured (dns.upstream.servers, wan.dns): queries to the pool rec get SERVFAIL\n"
	}
	return b.String()
}

// dnsdistConfText is the static dnsdist.conf (R-DNS-3, R-DNS-4).
func dnsdistConfText(m *model.Model) string {
	local6 := ""
	if m.IPv6On() {
		// R-V6-8
		local6 = "addLocal(\"[::]:53\")\n"
	}
	tmpl, leases := dnsdistConfTemplate, dnsdistLeases
	if leasedActive(m) { // Q-DNS-6: the names are pushed live; no names file is read (a file left by an older version would resurrect stale names)
		tmpl, leases = dnsdistConfBody+dnsdistLiveLua+dnsdistConfTail, "/dev/null"
	}
	servers := dnsdistKnotServer
	if distro.Of(m.Distro).DnsForwardOnly {
		servers = dnsdistForwardServers(m)
		tmpl = strings.Replace(tmpl, dnsdistKnotComment, dnsdistForwardComment, 1)
	}
	tmpl = strings.Replace(tmpl, "%(servers)s", servers, 1) // before the replacer: it does not rescan what it inserts
	s := strings.NewReplacer("%(data)s", dnsdistData, "%(leases)s", leases, "%(key)s", dnsdistKey, "%(console)s", dnsdistConsole,
		"%(backend)s", dnsdistBackend, "%(health)s", dnsHealthName, "%(local6)s", local6).Replace(tmpl)
	return strings.ReplaceAll(s, "%%", "%")
}

// renderDnsdist implements R-DNS-1 (files), R-LOG-6 (journal namespace) and the disabled case of R-DNS-2.
func renderDnsdist(m *model.Model, p *plan.Plan) {
	dnsdistConf := distro.Of(m.Distro).DnsdistConf // R-DNS-1: the file the family's dnsdist.service reads
	p.Own(dnsdistConf, dnsdistData, dnsdistClient, dnsdistDropin, dnsdistJournal)
	if len(dnsLans(m)) == 0 {
		p.AddService(dnsdistService, "dns", false, "stopped")
		return
	}
	p.AddPackage("dnsdist")
	p.AddFile(dnsdistConf, dnsdistConfText(m), plan.Component("dns"), plan.Mode(0o644), plan.Notify("restart dnsdist"),
		plan.Validate("dnsdist --check-config -C %s"))
	p.AddFile(dnsdistData, dnsdistDataFile(m), plan.Component("dns"), plan.Notify("reload dnsdist"))
	p.AddFile(dnsdistClient, dnsdistClientLua, plan.Component("dns"), plan.Mode(0o600))
	p.AddService(dnsdistService, "dns", true, "started")
	if dnsdistLogOn(m) {
		p.AddFile(dnsdistDropin, "[Service]\n"+
			"LogNamespace="+paths.DNSLogNamespace+"\n"+
			"SyslogIdentifier="+dnsdistIdent+"\n",
			plan.Component("dns"), plan.Notify("daemon-reload", "restart dnsdist"))
		p.AddFile(dnsdistJournal, "[Journal]\n"+
			"Storage=persistent\n"+
			fmt.Sprintf("MaxRetentionSec=%dh\n", dnsdistRetainHours(m)),
			plan.Component("dns"), plan.Notify("restart journald@dmz-dns"))
	}
}
