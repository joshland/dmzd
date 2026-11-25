// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

// probe checks one row against the running system: what it saw, and whether that is what gateway.yml asks for.
type probe func(Live) (seen string, ok bool)

// item is one comparable thing: its value in the export (as the migrator wrote it) and in gateway.yml, and how to see it live.
type item struct {
	area, key  string
	sense, yml string
	inSense    bool
	inYML      bool
	why        string // a reason shown when the values differ
	same       string // a reason shown when the values differ but the difference is covered (empty: it is a real difference)
	probe      probe
}

// diff is the rows of a comparison of the converted export (exp) with the deployed gateway.yml (dep).
type diff struct {
	exp, dep any
	beside   bool // gateway.yml runs beside the box in service (parallel.go)
	items    []item
}

// Q-MIG-5: what is expected of a node beside the box in service, said on a row that differs on purpose.
const (
	ownAddr = "this node's own address beside the box in service; the export's is taken at the cutover"
	dhcpOff = "DHCP off beside the box in service (on at the cutover)"
	vipLeft = "the export's CARP address is left out beside the box in service (added at the cutover)"
)

func (d *diff) add(it item) { d.items = append(d.items, it) }

// keyed compares two keyed sets: every key of either side is one item.
func (d *diff) keyed(area string, exp, dep map[string]string, why string, pr func(key, yml string) probe) {
	keys := map[string]bool{}
	for k := range exp {
		keys[k] = true
	}
	for k := range dep {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		e, inE := exp[k]
		y, inY := dep[k]
		it := item{area: area, key: k, sense: e, yml: y, inSense: inE, inYML: inY, why: why}
		if inY && pr != nil {
			it.probe = pr(k, y)
		}
		d.add(it)
	}
}

// compare builds the rows of the export against gateway.yml. The export side is the migrator's own output (opnsense.Convert), so a value means what
// the migrator would write; what it cannot write comes from its report and from the export's filter rules (rules.go).
func compare(exp, dep any) *diff {
	d := &diff{exp: exp, dep: dep}
	d.beside, _ = beside(exp, dep)
	d.wan()
	d.zones()
	d.vips()
	d.routes()
	d.dhcp()
	d.dns()
	d.forwards()
	d.snat()
	d.firewall()
	d.bgp()
	return d
}

func (d *diff) wan() {
	for _, f := range [][]string{{"address"}, {"gateway"}, {"mode"}, {"ipv6", "tunnel", "server_ipv4"}, {"ipv6", "tunnel", "client_ipv6"}, {"ipv6", "tunnel", "server_ipv6"}, {"ipv6", "tunnel", "update", "tunnel_id"}} {
		e, y := str(get(d.exp, append([]string{"wan"}, f...)...)), str(get(d.dep, append([]string{"wan"}, f...)...))
		if e == "" && y == "" {
			continue
		}
		it := item{area: "wan", key: strings.Join(f, "."), sense: e, yml: y, inSense: e != "", inYML: y != ""}
		if f[0] == "address" && y != "" {
			it.probe = wanProbe(str(get(d.dep, "wan", "name")), y)
			if d.beside {
				it.same = ownAddr
			}
		}
		d.add(it)
	}
}

// zone is one LAN zone as the comparison sees it, matched across the files by its network (the migrator names zones its own way, R-MIG-13).
type zone struct {
	name, addr, net, rng, domain, v6, ra string
	dhcpOn                               bool
	res                                  []any
}

func zonesOf(doc any) map[string]zone {
	out := map[string]zone{}
	for _, l := range lans(doc) {
		addr := str(get(l, "address"))
		n, ok := network(addr)
		if !ok {
			continue
		}
		name := str(get(l, "name"))
		if name == "" {
			name = str(get(l, "link"))
		}
		z := zone{name: name, addr: addr, net: n.String(), domain: str(get(l, "domain")), v6: str(get(l, "ipv6", "prefix")), dhcpOn: on(get(l, "dhcp", "enabled"), true), res: list(l, "dhcp", "reservations")}
		if z.dhcpOn {
			z.rng = canonRange(str(get(l, "dhcp", "range")))
		}
		if r := get(l, "ipv6", "ra"); r != nil {
			z.ra = str(r)
		}
		out[z.net] = z
	}
	return out
}

// carried is every address gateway.yml puts on this node besides the zone addresses: the HA virtual addresses and the secondary addresses,
// with where each is. An old address found here still answers after the cutover.
func carried(doc any) map[string]string {
	out := map[string]string{}
	put := func(v any, where string) {
		if s := host(str(v)); s != "" {
			out[s] = where
		}
	}
	for _, k := range []string{"wan", "lan", "lan6"} {
		put(get(doc, "ha", "vip", k), "ha.vip."+k)
	}
	for _, v := range list(doc, "ha", "vip", "secondary") {
		put(v, "ha.vip.secondary")
	}
	if m, ok := get(doc, "ha", "vip", "zones").(*config.Map); ok {
		for _, k := range m.Keys() {
			v, _ := m.Get(k)
			put(v, fmt.Sprintf("ha.vip.zones.%v", k))
		}
	}
	for _, l := range lans(doc) {
		for _, v := range list(l, "secondary") {
			put(v, "lan "+str(get(l, "name"))+" secondary")
		}
	}
	for _, v := range list(doc, "wan", "secondary") {
		put(v, "wan.secondary")
	}
	return out
}

func (d *diff) zones() {
	exp, dep, keep := zonesOf(d.exp), zonesOf(d.dep), carried(d.dep)
	nets := map[string]bool{}
	for k := range exp {
		nets[k] = true
	}
	for k := range dep {
		nets[k] = true
	}
	for _, n := range sortedKeys(nets) {
		e, inE := exp[n]
		y, inY := dep[n]
		name := y.name
		if !inY {
			name = e.name
		}
		key := func(f string) string { return fmt.Sprintf("%s %s %s", name, n, f) }
		if !inE || !inY {
			it := item{area: "zone", key: key("address"), sense: e.addr, yml: y.addr, inSense: inE, inYML: inY}
			if inY {
				it.probe = addrProbe(y.addr)
			}
			d.add(it)
			continue
		}
		it := item{area: "zone", key: key("address"), sense: e.addr, yml: y.addr, inSense: true, inYML: true, probe: addrProbe(y.addr),
			why: fmt.Sprintf("hosts with %s as gateway or DNS lose it at the cutover: carry it (ha.vip, lan.secondary) or change them", host(e.addr))}
		if w, ok := keep[host(e.addr)]; ok {
			it.same = fmt.Sprintf("the export's address is carried as %s", w)
		} else if d.beside {
			it.same = ownAddr
		}
		d.add(it)
		for _, f := range []struct{ k, e, y string }{{"dhcp range", e.rng, y.rng}, {"domain", e.domain, y.domain}, {"ipv6 prefix", e.v6, y.v6}, {"ipv6 ra", e.ra, y.ra}} {
			if f.e == "" && f.y == "" {
				continue
			}
			it := item{area: "zone", key: key(f.k), sense: f.e, yml: f.y, inSense: f.e != "", inYML: f.y != ""}
			if f.k == "dhcp range" {
				it.area = "dhcp"
				if f.y != "" {
					it.probe = poolProbe(y.net, f.y)
				}
				if d.beside && !y.dhcpOn {
					it.same = dhcpOff
				}
			}
			d.add(it)
		}
	}
}

func (d *diff) vips() {
	for _, k := range []string{"wan", "lan", "lan6"} {
		e, y := str(get(d.exp, "ha", "vip", k)), str(get(d.dep, "ha", "vip", k))
		if e == "" && y == "" {
			continue
		}
		it := item{area: "ha", key: "vip." + k, sense: e, yml: y, inSense: e != "", inYML: y != ""}
		if y != "" {
			it.probe = vipProbe(y)
		} else if d.beside {
			it.same = vipLeft
		}
		d.add(it)
	}
}

func (d *diff) routes() {
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, r := range list(doc, "routes") {
			m[canonNet(str(get(r, "to")))] = "via " + str(get(r, "via"))
		}
		return m
	}
	d.keyed("route", set(d.exp), set(d.dep), "", func(k, y string) probe { return routeProbe(k, strings.TrimPrefix(y, "via ")) })
}

func (d *diff) dhcp() {
	off := map[string]bool{} // reservations of a zone with DHCP off: kept in the file, not served
	for _, z := range zonesOf(d.dep) {
		for _, r := range z.res {
			off["reservation "+strings.ToLower(str(get(r, "mac")))] = !z.dhcpOn
		}
	}
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, z := range zonesOf(doc) {
			for _, r := range z.res {
				v := str(get(r, "ip"))
				if h := str(get(r, "hostname")); h != "" {
					v += " " + h
				}
				m["reservation "+strings.ToLower(str(get(r, "mac")))] = v
			}
		}
		return m
	}
	d.keyed("dhcp", set(d.exp), set(d.dep), "", func(k, y string) probe {
		if off[k] {
			return nil
		}
		ip, _, _ := strings.Cut(y, " ")
		return reservationProbe(strings.TrimPrefix(k, "reservation "), ip)
	})
}

func (d *diff) dns() {
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, h := range list(doc, "dns", "overrides", "hosts") {
			var a []string
			if l, ok := get(h, "address").([]any); ok {
				for _, x := range l {
					a = append(a, str(x))
				}
			} else {
				a = append(a, str(get(h, "address")))
			}
			sort.Strings(a)
			v := strings.Join(a, ", ")
			if o := str(get(h, "only")); o != "" {
				v += " (only " + o + ")"
			}
			m[strings.ToLower(strings.TrimSuffix(str(get(h, "name")), "."))] = v
		}
		return m
	}
	d.keyed("dns", set(d.exp), set(d.dep), "", func(k, y string) probe { return dnsProbe(k, y) })
}

func (d *diff) forwards() {
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, f := range list(doc, "firewall", "port_forwards") {
			k := str(get(f, "proto")) + "/" + str(get(f, "port"))
			if w := str(get(f, "wan_ip")); w != "" {
				k += " on " + w
			}
			v := str(get(f, "to"))
			if tp := str(get(f, "to_port")); tp != "" && tp != str(get(f, "port")) {
				v += ":" + tp
			}
			if fr := str(get(f, "from")); fr != "" {
				v += " from " + fr
			}
			m[k] = v
		}
		return m
	}
	d.keyed("port forward", set(d.exp), set(d.dep), "", func(k, y string) probe { return forwardProbe(k, y) })
}

func (d *diff) snat() {
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, s := range list(doc, "firewall", "snat") {
			k := str(get(s, "from"))
			if t := str(get(s, "to")); t != "" {
				k += " to " + t
			}
			v := str(get(s, "wan_ip"))
			if on(get(s, "static_ports"), false) {
				v += " static-ports"
				if p := str(get(s, "ports")); p != "" {
					v += " " + p
				}
			}
			m[k] = v
		}
		return m
	}
	d.keyed("snat", set(d.exp), set(d.dep), "", func(k, y string) probe { return snatProbe(k, y) })
}

func (d *diff) firewall() {
	e, y := str(get(d.exp, "firewall", "lan_to_wan")), str(get(d.dep, "firewall", "lan_to_wan"))
	if e != "" || y != "" {
		d.add(item{area: "firewall", key: "lan_to_wan", sense: e, yml: y, inSense: e != "", inYML: y != ""})
	}
}

func (d *diff) bgp() {
	asn := func(doc any) string {
		if !on(get(doc, "routing", "bgp", "enabled"), false) {
			return ""
		}
		return str(get(doc, "routing", "bgp", "asn"))
	}
	if e, y := asn(d.exp), asn(d.dep); e != "" || y != "" {
		d.add(item{area: "bgp", key: "local AS", sense: e, yml: y, inSense: e != "", inYML: y != ""})
	}
	set := func(doc any) map[string]string {
		m := map[string]string{}
		if asn(doc) == "" {
			return m
		}
		for _, n := range list(doc, "routing", "bgp", "neighbors") {
			m["neighbor "+str(get(n, "address"))] = "AS " + str(get(n, "asn"))
		}
		return m
	}
	d.keyed("bgp", set(d.exp), set(d.dep), "", func(k, y string) probe { return bgpProbe(strings.TrimPrefix(k, "neighbor ")) })
}

// rows turns the items into report rows: the verdict of each and, for the ones in gateway.yml, the probe that checks them live.
func (d *diff) rows() ([]Row, []probe) {
	var rows []Row
	var probes []probe
	for _, it := range d.items {
		r := Row{Area: it.area, Key: it.key, Sense: it.sense, YML: it.yml}
		switch {
		case it.inSense && !it.inYML && it.same != "":
			r.V, r.YML, r.Why = OK, "-", it.same
		case it.inSense && !it.inYML:
			r.V, r.YML = Missing, "-"
		case !it.inSense && it.inYML:
			r.V, r.Sense = Extra, "-"
		case it.sense == it.yml:
			r.V = OK
		case it.same != "":
			r.V, r.Why = OK, it.same
		default:
			r.V, r.Why = Differs, it.why
		}
		rows = append(rows, r)
		probes = append(probes, it.probe)
	}
	return rows, probes
}

// migratorRows are the migrator's own notes: what it could not write (BY HAND) and what only the admin can settle (REVIEW). The MAC and
// interface-name notes are about writing a new file, not about a deployed one, and the summary of the filter rules is replaced by one row per
// rule (rules.go).
func migratorRows(rep opnsense.Report) []Row {
	var out []Row
	for _, it := range rep.Items {
		if it.Level == opnsense.Mapped || it.Area == "mac" || it.Area == "interface name" || it.Area == "filter rules" {
			continue
		}
		head, rest, _ := strings.Cut(it.Text, "\n")
		r := Row{V: ByHand, Area: it.Area, Sense: head}
		if it.Level == opnsense.Review {
			r.V = Review
		}
		if rest != "" {
			r.Why = strings.ReplaceAll(strings.TrimSpace(rest), "\n", "; ")
		}
		out = append(out, r)
	}
	return out
}
