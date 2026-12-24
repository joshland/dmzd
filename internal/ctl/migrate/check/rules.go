// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

// xnode is an element of the export, read without a schema: the migrator's tree is internal to it, and the filter rules are read here on
// their own so that a rule the migrator does not look at is still listed.
type xnode struct {
	XMLName xml.Name
	Text    string  `xml:",chardata"`
	Kids    []xnode `xml:",any"`
}

func parseXML(b []byte) (*xnode, error) {
	var n xnode
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	if err := dec.Decode(&n); err != nil {
		return nil, err
	}
	return &n, nil
}

func (n *xnode) child(name string) *xnode {
	if n == nil {
		return nil
	}
	for i := range n.Kids {
		if n.Kids[i].XMLName.Local == name {
			return &n.Kids[i]
		}
	}
	return nil
}

func (n *xnode) at(path string) *xnode {
	for _, p := range strings.Split(path, "/") {
		n = n.child(p)
	}
	return n
}

func (n *xnode) all(name string) []*xnode {
	var out []*xnode
	if n == nil {
		return nil
	}
	for i := range n.Kids {
		if n.Kids[i].XMLName.Local == name {
			out = append(out, &n.Kids[i])
		}
	}
	return out
}

func (n *xnode) str(path string) string {
	if c := n.at(path); c != nil {
		return strings.TrimSpace(c.Text)
	}
	return ""
}

// flag is a pfSense-style switch: present and not "0" is on (pfSense writes `<disabled></disabled>`, OPNsense 1).
func (n *xnode) flag(path string) bool {
	c := n.at(path)
	if c == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(c.Text)) {
	case "0", "no", "false", "off":
		return false
	}
	return true
}

// rule is one enabled filter rule of the export, in a form an admin recognises from the *Sense GUI.
type rule struct {
	iface, action, proto, src, dst, descr string
	lanAny                                bool // the default "LAN to any" pass rule, which the migrator writes as lan_to_wan: allow
	aliasSrc                              bool // lanAny with an alias as the source (an admin's "InternalNets"): covered when the alias is the LAN's networks
}

func (r rule) text() string {
	s := fmt.Sprintf("%s %s %s -> %s", r.action, r.proto, r.src, r.dst)
	if r.descr != "" {
		s += fmt.Sprintf(" %q", r.descr)
	}
	return s
}

// ifaceName is an interface key with its description, as the GUI shows it ("opt2 (KUBERNETES)").
func ifaceName(root *xnode, keys string) string {
	var out []string
	for _, k := range strings.Split(keys, ",") {
		k = strings.TrimSpace(k)
		if d := root.str("interfaces/" + k + "/descr"); d != "" && !strings.EqualFold(d, k) {
			k += " (" + d + ")"
		}
		out = append(out, k)
	}
	if len(out) == 0 || out[0] == "" {
		return "floating"
	}
	return strings.Join(out, ",")
}

func endpoint(net, not, port string) string {
	if net == "" {
		net = "any"
	}
	if not == "1" {
		net = "!" + net
	}
	if port != "" {
		net += ":" + port
	}
	return net
}

// rules reads the enabled filter rules of both layouts: the OPNsense MVC list (OPNsense/Firewall/Filter/rules/rule) and the legacy list
// (filter/rule) that pfSense and older OPNsense keep.
func rules(root *xnode) []rule {
	var out []rule
	lans := map[string]bool{}
	for _, i := range root.at("interfaces").Kids {
		if k := i.XMLName.Local; k != "wan" && strings.Contains(i.str("ipaddr"), ".") {
			lans[k] = true
		}
	}
	for _, r := range bySequence(root.at("OPNsense/Firewall/Filter/rules").all("rule")) { // report-169: OPNsense's order
		if r.str("enabled") == "0" {
			continue
		}
		x := rule{iface: r.str("interface"), action: r.str("action"), proto: strings.ToLower(r.str("protocol")),
			src: endpoint(r.str("source_net"), r.str("source_not"), r.str("source_port")), dst: endpoint(r.str("destination_net"), r.str("destination_not"), r.str("destination_port")),
			descr: r.str("description")}
		out = append(out, finish(x, lans, r.str("direction"), r.str("ipprotocol"), r.str("gateway")))
	}
	for _, r := range root.at("filter").all("rule") {
		if r.flag("disabled") {
			continue
		}
		side := func(s string) string {
			e := r.child(s)
			net := "any"
			switch {
			case e.child("network") != nil:
				net = e.str("network")
			case e.child("address") != nil:
				net = e.str("address")
			}
			not := ""
			if e.child("not") != nil {
				not = "1"
			}
			return endpoint(net, not, e.str("port"))
		}
		x := rule{iface: r.str("interface"), action: r.str("type"), proto: strings.ToLower(r.str("protocol")), src: side("source"), dst: side("destination"), descr: r.str("descr")}
		out = append(out, finish(x, lans, r.str("direction"), r.str("ipprotocol"), r.str("gateway")))
	}
	for i := range out {
		out[i].iface = ifaceName(root, out[i].iface)
	}
	return out
}

// finish fills the defaults and marks the default "LAN to any" rule (pass, any protocol, from any, the LAN net or an alias, to any, on a LAN, no
// gateway, IPv4, IPv6 or both: dmzd's lan -> wan rule matches the interfaces, so it covers both families).
func finish(x rule, lans map[string]bool, dir, ipp, gw string) rule {
	if x.action == "" {
		x.action = "pass"
	}
	if x.proto == "" {
		x.proto = "any"
	}
	onLAN := false
	for _, k := range strings.Split(x.iface, ",") {
		onLAN = onLAN || lans[strings.TrimSpace(k)]
	}
	alias := x.src != "" && !strings.ContainsAny(x.src, ".:/()!,") && x.src != "any" && x.src != "lan" && !strings.HasSuffix(x.src, "ip")
	src := x.src == "any" || x.src == "lan" || alias
	x.lanAny = onLAN && x.action == "pass" && x.proto == "any" && src && x.dst == "any" && gw == "" && (dir == "" || dir == "in") &&
		(ipp == "" || ipp == "inet" || ipp == "inet6" || ipp == "inet46")
	x.aliasSrc = x.lanAny && alias
	return x
}

// ruleRows is one row per enabled filter rule of the export, in its order. The migrator's fate of each (R-FW-59) says what to compare: a rule it
// wrote is looked up in gateway.yml by its id (OK, DIFFERS, or MISSING); one it wrote disabled is REVIEW until gateway.yml has it; the default
// LAN rule is OK while gateway.yml lets the LANs out; one it could not write is BY HAND with the reason. Without the fates (an export the two
// readers count differently) every rule but the default LAN rule is BY HAND, as before.
func ruleRows(root *xnode, exp, dep any, fates []opnsense.RuleFate) []Row {
	var out []Row
	allowed := str(get(dep, "firewall", "lan_to_wan")) == "allow"
	expRules, depRules := rulesByID(exp), rulesByID(dep)
	// A gateway.yml without firewall.rules was migrated before filter rules were (R-FW-59): its rules stay BY HAND, as that migration reported
	// them, instead of failing as MISSING (owner, 2026-12-19). One rule in the file and every rule is compared by id.
	legacy := get(dep, "firewall", "rules") == nil
	rs := rules(root)
	if len(fates) != len(rs) {
		fates = nil
	}
	n := map[string]int{}
	for i, r := range rs {
		n[r.iface]++
		key := fmt.Sprintf("%s #%d", r.iface, n[r.iface])
		row := Row{V: ByHand, Area: "filter rule", Key: key, Sense: r.text()}
		var f opnsense.RuleFate
		if fates != nil {
			f = fates[i]
		}
		switch {
		case r.lanAny && allowed && (fates == nil || f.Fate == "preset"):
			row.V, row.YML = OK, "lan_to_wan: allow"
			if r.aliasSrc {
				row.Why = fmt.Sprintf("covered when the alias %s is the LAN's own networks (lan_to_wan allows every client of the zone, IPv4 and IPv6)", r.src)
			}
		case legacy && (f.Fate == "rule" || f.Fate == "disabled"):
			row.Why = "migrated before filter rules were: dmzctl migrate now writes it as rule " + f.ID
			if f.Fate == "disabled" {
				row.Why += " (disabled: " + f.Why + ")"
			}
		case f.Fate == "rule" || f.Fate == "disabled":
			e, y := expRules[f.ID], depRules[f.ID]
			switch {
			case y == nil && f.Fate == "disabled":
				row.V, row.Why = Review, "the migrator writes it as rule "+f.ID+" with enabled: false: "+f.Why
			case y == nil:
				row.V, row.Why = Missing, "the migrator writes it as rule "+f.ID
			case f.Fate == "disabled" && !on(get(y, "enabled"), true):
				row.V, row.YML = Review, "rule "+f.ID+" (disabled): "+ruleText(y)
				row.Why = "still disabled in gateway.yml: " + f.Why + ". Enable it once it says what the export meant, or remove it"
			case ruleText(e) == ruleText(y):
				row.V, row.YML = OK, "rule "+f.ID+": "+ruleText(y)
				if f.Fate == "disabled" {
					row.Why = "the migrator wrote it disabled (" + f.Why + "); gateway.yml enables it"
				}
			default:
				row.V, row.YML = Differs, "rule "+f.ID+": "+ruleText(y)
				row.Why = "the migrator writes " + ruleText(e)
			}
		case f.Fate == "not migrated":
			row.Why = f.Why
		}
		if r.lanAny && f.Fate == "rule" && !legacy { // report-170: a zone's "pass any" is lan_to_wan: allow (the internet) and a rule (the other zones)
			switch {
			case !allowed:
				row.V, row.Why = Differs, "lan_to_wan is not allow: the rule's way to the internet is missing (the migrator writes lan_to_wan: allow and "+f.ID+")"
			case row.V == OK:
				row.YML = "lan_to_wan: allow; " + row.YML
			}
		}
		out = append(out, row)
		if f.Self != "" && !legacy { // Q-MIG-6 A: the part of a zone's "pass any" that reached the firewall itself
			srow := Row{V: OK, Area: "filter rule", Key: key + " (to the box)", Sense: r.text()}
			switch e, y := expRules[f.Self], depRules[f.Self]; {
			case y == nil:
				srow.V, srow.Why = Missing, "the migrator writes rule "+f.Self+" to self: on *Sense the zone's any held the firewall itself (Q-MIG-6)"
			case ruleText(e) == ruleText(y):
				srow.YML = "rule " + f.Self + ": " + ruleText(y)
			default:
				srow.V, srow.YML, srow.Why = Differs, "rule "+f.Self+": "+ruleText(y), "the migrator writes "+ruleText(e)
			}
			out = append(out, srow)
		}
	}
	// One interface's rules together, in the export's order (the order *Sense evaluates them in).
	ifc := func(k string) string { i := strings.LastIndex(k, " #"); return k[:i] }
	sort.SliceStable(out, func(i, j int) bool { return ifc(out[i].Key) < ifc(out[j].Key) })
	return out
}

// rulesByID are a document's firewall.rules by id.
func rulesByID(doc any) map[string]any {
	m := map[string]any{}
	for _, r := range list(doc, "firewall", "rules") {
		if id := str(get(r, "id")); id != "" {
			m[id] = r
		}
	}
	return m
}

// ruleText is a rule's matching fields in a fixed order (not its comment, log or enabled), for comparing the export with gateway.yml.
func ruleText(r any) string {
	var parts []string
	for _, k := range []string{"interface", "action", "proto", "from", "to", "ports", "from_ports"} {
		v := get(r, k)
		if v == nil {
			continue
		}
		var s string
		if l, ok := v.([]any); ok {
			var xs []string
			for _, x := range l {
				xs = append(xs, str(x))
			}
			s = "[" + strings.Join(xs, ", ") + "]"
		} else {
			s = str(v)
		}
		parts = append(parts, k+"="+s)
	}
	return strings.Join(parts, " ")
}

// bySequence orders OPNsense's MVC filter rules by `sequence` as OPNsense evaluates them, equal ones in the export's order; with a rule that has
// no readable sequence the export's order is kept (report-169; the migrator does the same).
func bySequence(rules []*xnode) []*xnode {
	keys := make([]int, len(rules))
	for i, r := range rules {
		n, err := strconv.Atoi(strings.TrimSpace(r.str("sequence")))
		if err != nil {
			return rules
		}
		keys[i] = n
	}
	out := append([]*xnode(nil), rules...)
	idx := make([]int, len(rules))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return keys[idx[a]] < keys[idx[b]] })
	for i, j := range idx {
		out[i] = rules[j]
	}
	return out
}
