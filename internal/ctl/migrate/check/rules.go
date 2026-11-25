// SPDX-License-Identifier: GPL-2.0-only

package check

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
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
	for _, r := range root.at("OPNsense/Firewall/Filter/rules").all("rule") {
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

// ruleRows lists every enabled rule as BY HAND, except the default LAN rule when gateway.yml already allows the LANs out.
func ruleRows(root *xnode, dep any) []Row {
	var out []Row
	allowed := str(get(dep, "firewall", "lan_to_wan")) == "allow"
	n := map[string]int{}
	for _, r := range rules(root) {
		n[r.iface]++
		key := fmt.Sprintf("%s #%d", r.iface, n[r.iface])
		if r.lanAny && allowed {
			row := Row{V: OK, Area: "filter rule", Key: key, Sense: r.text(), YML: "lan_to_wan: allow"}
			if r.aliasSrc {
				row.Why = fmt.Sprintf("covered when the alias %s is the LAN's own networks (lan_to_wan allows every client of the zone, IPv4 and IPv6)", r.src)
			}
			out = append(out, row)
			continue
		}
		out = append(out, Row{V: ByHand, Area: "filter rule", Key: key, Sense: r.text()})
	}
	// One interface's rules together, in the export's order (the order *Sense evaluates them in).
	ifc := func(k string) string { i := strings.LastIndex(k, " #"); return k[:i] }
	sort.SliceStable(out, func(i, j int) bool { return ifc(out[i].Key) < ifc(out[j].Key) })
	return out
}
