// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"fmt"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/parallel"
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
	ownWAN  = "on this node's own WAN address beside the box in service; the export's at the cutover"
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

// zonesOf and carried are the parallel package's (one implementation with the posture, R-MIG-15).
var (
	zonesOf = parallel.Zones
	carried = parallel.Carried
)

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
		name := y.Name
		if !inY {
			name = e.Name
		}
		key := func(f string) string { return fmt.Sprintf("%s %s %s", name, n, f) }
		if !inE || !inY {
			it := item{area: "zone", key: key("address"), sense: e.Addr, yml: y.Addr, inSense: inE, inYML: inY}
			if inY {
				it.probe = addrProbe(y.Addr)
			}
			d.add(it)
			continue
		}
		it := item{area: "zone", key: key("address"), sense: e.Addr, yml: y.Addr, inSense: true, inYML: true, probe: addrProbe(y.Addr),
			why: fmt.Sprintf("hosts with %s as gateway or DNS lose it at the cutover: carry it (ha.vip, lan.secondary) or change them", host(e.Addr))}
		if w, ok := keep[host(e.Addr)]; ok {
			it.same = fmt.Sprintf("the export's address is carried as %s", w)
		} else if d.beside {
			it.same = ownAddr
		}
		d.add(it)
		for _, f := range []struct{ k, e, y string }{{"dhcp range", e.Range, y.Range}, {"domain", e.Domain, y.Domain}, {"ipv6 prefix", e.V6, y.V6}, {"ipv6 ra", e.RA, y.RA}} {
			if f.e == "" && f.y == "" {
				continue
			}
			it := item{area: "zone", key: key(f.k), sense: f.e, yml: f.y, inSense: f.e != "", inYML: f.y != ""}
			if f.k == "dhcp range" {
				it.area = "dhcp"
				if f.y != "" {
					it.probe = poolProbe(y.Net, f.y)
				}
				if d.beside && !y.DHCPOn {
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
		for _, r := range z.Res {
			off["reservation "+strings.ToLower(str(get(r, "mac")))] = !z.DHCPOn
		}
	}
	set := func(doc any) map[string]string {
		m := map[string]string{}
		for _, z := range zonesOf(doc) {
			for _, r := range z.Res {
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
	// R-MIG-16: beside the box, a SNAT rule on the export's WAN address moves to the node's own
	if ew, yw := host(str(get(d.exp, "wan", "address"))), host(str(get(d.dep, "wan", "address"))); d.beside && ew != yw && parallel.IsAddr(ew) && parallel.IsAddr(yw) {
		for i := range d.items {
			it := &d.items[i]
			if it.area == "snat" && it.inSense && it.inYML && it.sense != it.yml && strings.ReplaceAll(it.sense, ew, yw) == it.yml {
				it.same = ownWAN
			}
		}
	}
}

func (d *diff) firewall() {
	e, y := str(get(d.exp, "firewall", "lan_to_wan")), str(get(d.dep, "firewall", "lan_to_wan"))
	if e != "" || y != "" {
		d.add(item{area: "firewall", key: "lan_to_wan", sense: e, yml: y, inSense: e != "", inYML: y != ""})
	}
	// Aliases and groups by name (R-FW-59): the type and the items as a set, a group's interfaces as a set. A gateway.yml migrated before rules
	// were (no firewall.rules) has none of them, and its rules stay BY HAND (rules.go): its aliases and groups are not listed either.
	if get(d.dep, "firewall", "rules") == nil {
		return
	}
	d.keyed("alias", aliasTexts(d.exp), aliasTexts(d.dep), "", nil)
	d.keyed("interface group", groupTexts(d.exp), groupTexts(d.dep), "", nil)
}

// aliasTexts are a document's firewall.aliases by name: "type: items" with the items sorted, so their order does not count.
func aliasTexts(doc any) map[string]string {
	out := map[string]string{}
	for _, a := range list(doc, "firewall", "aliases") {
		n := str(get(a, "name"))
		if n == "" {
			continue
		}
		var items []string
		for _, i := range list(a, "items") {
			items = append(items, str(i))
		}
		sort.Strings(items)
		out[n] = str(get(a, "type")) + ": " + strings.Join(items, ", ")
	}
	return out
}

// groupTexts are a document's firewall.groups by name: the interfaces, sorted.
func groupTexts(doc any) map[string]string {
	out := map[string]string{}
	m, _ := get(doc, "firewall", "groups").(*config.Map)
	if m == nil {
		return out
	}
	for _, k := range m.Keys() {
		v, _ := m.Get(k)
		var ifs []string
		for _, i := range list(v) {
			ifs = append(ifs, str(i))
		}
		if len(ifs) == 0 {
			ifs = []string{str(v)}
		}
		sort.Strings(ifs)
		out[str(k)] = strings.Join(ifs, ", ")
	}
	return out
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

// migratorRows are the migrator's own notes: what it could not write (BY HAND) and what only the admin can settle (REVIEW); what the export had off
// or empty is no work for the cutover and gets no row (R-MIG-24). The MAC and
// interface-name notes are about writing a new file, not about a deployed one, and the summary of the filter rules is replaced by one row per
// rule (rules.go).
func migratorRows(rep opnsense.Report) []Row {
	var out []Row
	for _, it := range rep.Items {
		if it.Level == opnsense.Mapped || it.Level == opnsense.Off || it.Area == "mac" || it.Area == "interface name" || it.Area == "filter rules" {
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
